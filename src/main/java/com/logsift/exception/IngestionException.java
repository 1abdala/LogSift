package com.logsift.exception;

/** An upload could not be processed (I/O or database failure); the job is marked FAILED. */
public class IngestionException extends RuntimeException {

    private final long jobId;

    public IngestionException(long jobId, String message, Throwable cause) {
        super(message, cause);
        this.jobId = jobId;
    }

    public long getJobId() {
        return jobId;
    }
}
