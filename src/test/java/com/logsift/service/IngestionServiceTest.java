package com.logsift.service;

import com.logsift.domain.IngestionJob;
import com.logsift.domain.JobStatus;
import com.logsift.domain.SourceType;
import com.logsift.exception.DuplicateUploadException;
import com.logsift.exception.IngestionException;
import com.logsift.parser.AccessLogParser;
import com.logsift.parser.AuthLogParser;
import com.logsift.parser.LogParserFactory;
import com.logsift.parser.ParsedEvent;
import com.logsift.repository.IngestionJobRepository;
import com.logsift.repository.LogEventBatchInserter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.core.io.InputStreamSource;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit test: real parsers, but the database is replaced by Mockito mocks, so this runs in
 * milliseconds without MySQL. We verify the service's own logic: counting, batching,
 * error samples and failure handling.
 */
@ExtendWith(MockitoExtension.class)
class IngestionServiceTest {

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-03-10T12:00:00Z"), ZoneOffset.UTC);
    private static final String GOOD_LINE =
            "Mar  5 14:03:02 web01 sshd[1]: Failed password for root from 203.0.113.45 port 1 ssh2";

    @Mock
    private IngestionJobRepository jobRepository;
    @Mock
    private LogEventBatchInserter eventInserter;
    @Mock
    private DetectionService detectionService;

    private IngestionService service;

    @BeforeEach
    void setUp() {
        LogParserFactory factory = new LogParserFactory(List.of(new AuthLogParser(CLOCK), new AccessLogParser()));
        service = new IngestionService(factory, jobRepository, eventInserter, detectionService, CLOCK);

        // Simulate the database assigning id 42 on save. lenient(): the duplicate-upload test
        // never reaches save(), and Mockito's strict mode would otherwise flag the unused stub.
        lenient().when(jobRepository.save(any(IngestionJob.class))).thenAnswer(invocation -> {
            IngestionJob job = invocation.getArgument(0);
            ReflectionTestUtils.setField(job, "id", 42L);
            return job;
        });
        lenient().when(jobRepository.findByContentSha256(anyString())).thenReturn(Optional.empty());
    }

    /** InputStreamSource is a functional interface: a lambda that opens a fresh stream each time. */
    private static InputStreamSource stream(String content) {
        return () -> new ByteArrayInputStream(content.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void identicalFileIsRejectedAsDuplicate() {
        // Regression test: see DEBUGGING.md, bug #2 (re-upload doubled events and caused false alerts).
        IngestionJob earlier = IngestionJob.start("auth.log", SourceType.AUTH_LOG, "x", CLOCK.instant().atZone(ZoneOffset.UTC).toLocalDateTime());
        ReflectionTestUtils.setField(earlier, "id", 7L);
        String hash = IngestionService.sha256(stream(GOOD_LINE));
        when(jobRepository.findByContentSha256(hash)).thenReturn(Optional.of(earlier));

        assertThatThrownBy(() -> service.ingest("copy-of-auth.log", SourceType.AUTH_LOG, stream(GOOD_LINE)))
                .isInstanceOf(DuplicateUploadException.class)
                .hasMessage("This file was already uploaded as job 7");
        verify(jobRepository, never()).save(any());
        verify(eventInserter, never()).insertAll(anyLong(), anyList());
    }

    @Test
    void concurrentDuplicateCaughtByUniqueConstraint() {
        when(jobRepository.save(any(IngestionJob.class))).thenThrow(new DataIntegrityViolationException("uk_jobs_content_sha256"));

        assertThatThrownBy(() -> service.ingest("auth.log", SourceType.AUTH_LOG, stream(GOOD_LINE)))
                .isInstanceOf(DuplicateUploadException.class);
    }

    @Test
    void hashIsStoredOnTheJob() {
        IngestionJob job = service.ingest("auth.log", SourceType.AUTH_LOG, stream(GOOD_LINE)).job();

        assertThat(job.getContentSha256()).hasSize(64).isEqualTo(IngestionService.sha256(stream(GOOD_LINE)));
    }

    @Test
    void sha256OfKnownInput() {
        // Well-known test vector: SHA-256("abc")
        assertThat(IngestionService.sha256(stream("abc")))
                .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    @Test
    void countsParsedAndFailedLinesAndSkipsBlankLines() {
        String file = GOOD_LINE + "\n\ngarbage line\n   \n" + GOOD_LINE + "\nMar  5 14:0\n";
        when(detectionService.runForJob(42L)).thenReturn(1);

        IngestionResult result = service.ingest("auth.log", SourceType.AUTH_LOG, stream(file));

        IngestionJob job = result.job();
        assertThat(job.getStatus()).isEqualTo(JobStatus.COMPLETED);
        assertThat(job.getLinesRead()).isEqualTo(4);
        assertThat(job.getLinesParsed()).isEqualTo(2);
        assertThat(job.getLinesFailed()).isEqualTo(2);
        assertThat(job.getLinesRead()).isEqualTo(job.getLinesParsed() + job.getLinesFailed());
        assertThat(job.getFinishedAt()).isNotNull();
        assertThat(result.alertsTriggered()).isEqualTo(1);
        // Error samples carry the file line number (blank lines count for numbering).
        assertThat(job.getErrorSample()).contains("line 3: not a syslog line | garbage line");
        assertThat(job.getErrorSample()).contains("line 6:");
    }

    @Test
    void insertsEventsInBatches() {
        int lines = IngestionService.BATCH_SIZE * 2 + 1; // 1001 -> batches of 500, 500, 1
        String file = IntStream.range(0, lines).mapToObj(i -> GOOD_LINE).collect(Collectors.joining("\n"));
        // The service clears and reuses its batch list after each insert, so an ArgumentCaptor
        // would only see the final (empty) list. Record the size at the moment of each call.
        List<Integer> batchSizes = new ArrayList<>();
        doAnswer(invocation -> batchSizes.add(invocation.<List<ParsedEvent>>getArgument(1).size()))
                .when(eventInserter).insertAll(eq(42L), anyList());

        service.ingest("auth.log", SourceType.AUTH_LOG, stream(file));

        assertThat(batchSizes).containsExactly(500, 500, 1);
        verify(detectionService).runForJob(42L);
    }

    @Test
    void keepsOnlyTheFirstFiveErrorSamples() {
        String file = IntStream.range(0, 20).mapToObj(i -> "bad " + i).collect(Collectors.joining("\n"));

        IngestionJob job = service.ingest("x.log", SourceType.AUTH_LOG, stream(file)).job();

        assertThat(job.getLinesFailed()).isEqualTo(20);
        assertThat(job.getErrorSample().split("\n")).hasSize(IngestionService.MAX_ERROR_SAMPLES);
        verify(eventInserter, never()).insertAll(anyLong(), anyList()); // nothing valid, nothing written
    }

    @Test
    void overlongLineIsRejectedWithoutParsing() {
        String file = "Mar  5 10:00:00 web01 kernel: " + "x".repeat(IngestionService.MAX_LINE_LENGTH);

        IngestionJob job = service.ingest("x.log", SourceType.AUTH_LOG, stream(file)).job();

        assertThat(job.getLinesFailed()).isEqualTo(1);
        assertThat(job.getErrorSample()).contains("line longer than");
    }

    @Test
    void databaseFailureMarksJobFailedAndThrows() {
        doThrow(new DataAccessResourceFailureException("connection lost"))
                .when(eventInserter).insertAll(anyLong(), anyList());

        assertThatThrownBy(() -> service.ingest("auth.log", SourceType.AUTH_LOG, stream(GOOD_LINE)))
                .isInstanceOf(IngestionException.class)
                .hasMessageContaining("job 42");

        ArgumentCaptor<IngestionJob> saved = ArgumentCaptor.forClass(IngestionJob.class);
        verify(jobRepository, times(2)).save(saved.capture());
        IngestionJob job = saved.getValue();
        assertThat(job.getStatus()).isEqualTo(JobStatus.FAILED);
        assertThat(job.getContentSha256()).isNull(); // released so the file can be retried
        assertThat(job.getErrorSample()).contains("FATAL: DataAccessResourceFailureException: connection lost");
        verify(detectionService, never()).runForJob(anyLong());
    }
}
