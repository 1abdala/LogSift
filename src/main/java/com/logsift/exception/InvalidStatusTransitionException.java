package com.logsift.exception;

/** The requested alert status change is not allowed from the current status; HTTP 409 Conflict. */
public class InvalidStatusTransitionException extends RuntimeException {

    public InvalidStatusTransitionException(String message) {
        super(message);
    }
}
