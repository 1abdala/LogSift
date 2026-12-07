package com.logsift.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.LocalDateTime;
import java.util.List;

/**
 * One uploaded file. Records how many lines were read, parsed and rejected.
 * State changes go through intention-revealing methods (start, complete, fail)
 * instead of public setters, so the entity cannot reach an inconsistent state.
 */
@Entity
@Table(name = "ingestion_jobs")
public class IngestionJob {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY) // MySQL AUTO_INCREMENT generates the id
    private Long id;

    @Column(name = "file_name", nullable = false)
    private String fileName;

    @Enumerated(EnumType.STRING) // store "AUTH_LOG", not the ordinal 0/1 (safe if enum order changes)
    @Column(name = "source_type", nullable = false)
    private SourceType sourceType;

    /** SHA-256 of the file content; unique, so the same file cannot be ingested twice. */
    @Column(name = "content_sha256", columnDefinition = "CHAR(64)")
    private String contentSha256;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private JobStatus status;

    @Column(name = "lines_read", nullable = false)
    private int linesRead;

    @Column(name = "lines_parsed", nullable = false)
    private int linesParsed;

    @Column(name = "lines_failed", nullable = false)
    private int linesFailed;

    @Column(name = "error_sample", columnDefinition = "TEXT")
    private String errorSample;

    @Column(name = "started_at", nullable = false)
    private LocalDateTime startedAt;

    @Column(name = "finished_at")
    private LocalDateTime finishedAt;

    /** JPA needs a no-arg constructor; protected so application code uses start(). */
    protected IngestionJob() {
    }

    public static IngestionJob start(String fileName, SourceType sourceType, String contentSha256,
                                     LocalDateTime now) {
        IngestionJob job = new IngestionJob();
        job.fileName = fileName;
        job.sourceType = sourceType;
        job.contentSha256 = contentSha256;
        job.status = JobStatus.RUNNING;
        job.startedAt = now;
        return job;
    }

    public void recordParsed() {
        linesRead++;
        linesParsed++;
    }

    public void recordFailed() {
        linesRead++;
        linesFailed++;
    }

    public void complete(LocalDateTime now, List<String> errorSamples) {
        status = JobStatus.COMPLETED;
        finishedAt = now;
        errorSample = errorSamples.isEmpty() ? null : String.join("\n", errorSamples);
    }

    public void fail(LocalDateTime now, List<String> errorSamples, String reason) {
        status = JobStatus.FAILED;
        finishedAt = now;
        contentSha256 = null; // release the hash so the same file can be uploaded again
        StringBuilder sb = new StringBuilder();
        errorSamples.forEach(e -> sb.append(e).append('\n'));
        sb.append("FATAL: ").append(reason);
        errorSample = sb.toString();
    }

    public Long getId() { return id; }
    public String getFileName() { return fileName; }
    public SourceType getSourceType() { return sourceType; }
    public String getContentSha256() { return contentSha256; }
    public JobStatus getStatus() { return status; }
    public int getLinesRead() { return linesRead; }
    public int getLinesParsed() { return linesParsed; }
    public int getLinesFailed() { return linesFailed; }
    public String getErrorSample() { return errorSample; }
    public LocalDateTime getStartedAt() { return startedAt; }
    public LocalDateTime getFinishedAt() { return finishedAt; }
}
