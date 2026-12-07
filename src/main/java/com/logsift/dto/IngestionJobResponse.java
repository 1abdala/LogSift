package com.logsift.dto;

import com.logsift.domain.IngestionJob;
import com.logsift.domain.JobStatus;
import com.logsift.domain.SourceType;

import java.time.LocalDateTime;
import java.util.List;

/**
 * API view of an ingestion job. DTOs decouple the API from the database model: we can rename
 * a column or add an internal field without breaking clients, and we never accidentally
 * serialise lazy JPA relations.
 */
public record IngestionJobResponse(
        long id,
        String fileName,
        SourceType sourceType,
        JobStatus status,
        int linesRead,
        int linesParsed,
        int linesFailed,
        List<String> errorSample,
        LocalDateTime startedAt,
        LocalDateTime finishedAt) {

    public static IngestionJobResponse from(IngestionJob job) {
        List<String> errors = job.getErrorSample() == null ? List.of() : List.of(job.getErrorSample().split("\n"));
        return new IngestionJobResponse(job.getId(), job.getFileName(), job.getSourceType(), job.getStatus(),
                job.getLinesRead(), job.getLinesParsed(), job.getLinesFailed(), errors,
                job.getStartedAt(), job.getFinishedAt());
    }
}
