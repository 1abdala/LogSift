package com.logsift.exception;

/** Invalid client input that Bean Validation cannot express (e.g. empty upload); HTTP 400. */
public class BadRequestException extends RuntimeException {

    public BadRequestException(String message) {
        super(message);
    }
}
