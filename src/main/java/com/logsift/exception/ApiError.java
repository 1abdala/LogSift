package com.logsift.exception;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.time.Instant;
import java.util.List;

/**
 * The single JSON error format returned by every REST endpoint, e.g.
 * <pre>
 * {"timestamp":"...","status":400,"error":"Bad Request","message":"Validation failed",
 *  "path":"/api/events","fieldErrors":[{"field":"size","message":"must be less than or equal to 200"}]}
 * </pre>
 */
@JsonInclude(JsonInclude.Include.NON_EMPTY) // omit fieldErrors when there are none
public record ApiError(
        Instant timestamp,
        int status,
        String error,
        String message,
        String path,
        List<FieldError> fieldErrors) {

    public record FieldError(String field, String message) {
    }
}
