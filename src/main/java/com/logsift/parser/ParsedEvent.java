package com.logsift.parser;

import com.logsift.domain.EventType;
import com.logsift.domain.Severity;
import com.logsift.domain.SourceType;

import java.time.LocalDateTime;
import java.util.Objects;

/**
 * The output of a parser: one normalised event, independent of the original format.
 * A record is an immutable data carrier: the compiler generates the constructor,
 * accessors, equals, hashCode and toString.
 *
 * @param eventTime  in UTC
 * @param httpStatus null for non-HTTP events
 */
public record ParsedEvent(
        LocalDateTime eventTime,
        String host,
        SourceType sourceType,
        Severity severity,
        EventType eventType,
        String sourceIp,
        String username,
        Integer httpStatus,
        String message,
        String rawLine) {

    static final int MAX_MESSAGE = 1000;
    static final int MAX_HOST = 255;
    static final int MAX_USERNAME = 100;

    /** Compact constructor: validates and truncates so values always fit their DB columns. */
    public ParsedEvent {
        Objects.requireNonNull(eventTime, "eventTime");
        Objects.requireNonNull(sourceType, "sourceType");
        Objects.requireNonNull(severity, "severity");
        Objects.requireNonNull(eventType, "eventType");
        Objects.requireNonNull(rawLine, "rawLine");
        host = truncate(host, MAX_HOST);
        username = truncate(username, MAX_USERNAME);
        message = truncate(message == null ? "" : message, MAX_MESSAGE);
    }

    private static String truncate(String value, int max) {
        return value == null || value.length() <= max ? value : value.substring(0, max);
    }
}
