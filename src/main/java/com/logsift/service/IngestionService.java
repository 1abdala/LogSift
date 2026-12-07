package com.logsift.service;

import com.logsift.domain.IngestionJob;
import com.logsift.domain.SourceType;
import com.logsift.exception.DuplicateUploadException;
import com.logsift.exception.IngestionException;
import com.logsift.parser.LogParser;
import com.logsift.parser.LogParserFactory;
import com.logsift.parser.ParseResult;
import com.logsift.parser.ParsedEvent;
import com.logsift.repository.IngestionJobRepository;
import com.logsift.repository.LogEventBatchInserter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.InputStreamSource;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.time.Clock;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * Reads an uploaded file line by line, parses each line and stores events in batches.
 *
 * <p>Dependency injection: Spring creates this @Service once (a singleton) and passes the
 * collaborators to the constructor. The class never creates its own dependencies, so a
 * unit test can pass mocks instead.
 *
 * <p>Transactions: this method is intentionally NOT @Transactional. A file can have millions
 * of lines; one huge transaction would hold locks and undo log for the whole upload. Instead
 * the job row is saved first, each batch of events commits on its own, and the job is marked
 * COMPLETED (or FAILED) at the end, so the job status tells whether the data is complete.
 */
@Service
public class IngestionService {

    private static final Logger log = LoggerFactory.getLogger(IngestionService.class);

    static final int BATCH_SIZE = 500;
    static final int MAX_ERROR_SAMPLES = 5;
    static final int MAX_LINE_LENGTH = 8192;
    private static final int SAMPLE_LINE_CHARS = 120;

    private final LogParserFactory parserFactory;
    private final IngestionJobRepository jobRepository;
    private final LogEventBatchInserter eventInserter;
    private final DetectionService detectionService;
    private final Clock clock;

    public IngestionService(LogParserFactory parserFactory, IngestionJobRepository jobRepository,
                            LogEventBatchInserter eventInserter, DetectionService detectionService,
                            Clock clock) {
        this.parserFactory = parserFactory;
        this.jobRepository = jobRepository;
        this.eventInserter = eventInserter;
        this.detectionService = detectionService;
        this.clock = clock;
    }

    /**
     * @param source the file content; read twice (hash, then parse). MultipartFile implements
     *               InputStreamSource, and Spring keeps the upload in memory or a temp file.
     * @throws DuplicateUploadException if a file with identical content was already ingested
     */
    public IngestionResult ingest(String fileName, SourceType sourceType, InputStreamSource source) {
        LogParser parser = parserFactory.getParser(sourceType); // Strategy chosen by the Factory
        String hash = sha256(source);
        jobRepository.findByContentSha256(hash).ifPresent(existing -> {
            throw new DuplicateUploadException(existing.getId());
        });

        IngestionJob job;
        try {
            job = jobRepository.save(IngestionJob.start(fileName, sourceType, hash, now()));
        } catch (DataIntegrityViolationException race) {
            // Two identical uploads at the same time: both passed the check above, but the
            // UNIQUE constraint lets only one insert succeed.
            throw new DuplicateUploadException(jobRepository.findByContentSha256(hash)
                    .map(IngestionJob::getId).orElse(null));
        }
        List<String> errorSamples = new ArrayList<>();

        // try-with-resources closes the reader even if an exception is thrown.
        // Reading line by line keeps memory constant regardless of file size.
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(source.getInputStream(), StandardCharsets.UTF_8))) {
            List<ParsedEvent> batch = new ArrayList<>(BATCH_SIZE);
            String line;
            int lineNumber = 0;
            while ((line = reader.readLine()) != null) {
                lineNumber++;
                if (line.isBlank()) {
                    continue; // blank lines are not counted as read or failed
                }
                ParseResult result = line.length() > MAX_LINE_LENGTH
                        ? ParseResult.failure("line longer than " + MAX_LINE_LENGTH + " characters")
                        : parser.parse(line);

                // Pattern-matching switch over a sealed interface: the compiler checks that
                // both Success and Failure are handled.
                switch (result) {
                    case ParseResult.Success success -> {
                        job.recordParsed();
                        batch.add(success.event());
                        if (batch.size() >= BATCH_SIZE) {
                            flush(job, batch);
                        }
                    }
                    case ParseResult.Failure failure -> {
                        job.recordFailed();
                        if (errorSamples.size() < MAX_ERROR_SAMPLES) {
                            errorSamples.add(describeFailure(lineNumber, failure.reason(), line));
                        }
                    }
                }
            }
            flush(job, batch);
            job.complete(now(), errorSamples);
            job = jobRepository.save(job);
        } catch (IOException | RuntimeException e) {
            // Unexpected failure (unreadable stream, database down ...): record it on the job.
            job.fail(now(), errorSamples, e.getClass().getSimpleName() + ": " + e.getMessage());
            jobRepository.save(job);
            throw new IngestionException(job.getId(), "Ingestion failed for job " + job.getId(), e);
        }

        log.info("Job {} ({}, {}): read={}, parsed={}, failed={}", job.getId(), fileName, sourceType,
                job.getLinesRead(), job.getLinesParsed(), job.getLinesFailed());

        int alerts = detectionService.runForJob(job.getId());
        return new IngestionResult(job, alerts);
    }

    private void flush(IngestionJob job, List<ParsedEvent> batch) {
        if (batch.isEmpty()) {
            return;
        }
        eventInserter.insertAll(job.getId(), batch);
        batch.clear();
    }

    /** SHA-256 of the whole content as 64 hex characters, computed by streaming (constant memory). */
    static String sha256(InputStreamSource source) {
        try (InputStream in = source.getInputStream()) {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[8192];
            int read;
            while ((read = in.read(buffer)) != -1) {
                digest.update(buffer, 0, read);
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (IOException e) {
            throw new UncheckedIOException("Could not read uploaded file", e);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is always available in the JDK", e);
        }
    }

    private static String describeFailure(int lineNumber, String reason, String line) {
        String excerpt = line.length() > SAMPLE_LINE_CHARS ? line.substring(0, SAMPLE_LINE_CHARS) + "..." : line;
        return "line " + lineNumber + ": " + reason + " | " + excerpt;
    }

    private LocalDateTime now() {
        return LocalDateTime.now(clock);
    }
}
