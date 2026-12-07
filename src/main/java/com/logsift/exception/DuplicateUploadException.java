package com.logsift.exception;

/** The same file content was already ingested; HTTP 409 Conflict. */
public class DuplicateUploadException extends RuntimeException {

    private final Long existingJobId;

    public DuplicateUploadException(Long existingJobId) {
        super("This file was already uploaded" + (existingJobId == null ? "" : " as job " + existingJobId));
        this.existingJobId = existingJobId;
    }

    public Long getExistingJobId() {
        return existingJobId;
    }
}
