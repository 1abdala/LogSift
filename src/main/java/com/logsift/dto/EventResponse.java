package com.logsift.dto;

import com.logsift.domain.EventType;
import com.logsift.domain.LogEvent;
import com.logsift.domain.Severity;
import com.logsift.domain.SourceType;

import java.time.LocalDateTime;

public record EventResponse(
        long id,
        long jobId,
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

    public static EventResponse from(LogEvent e) {
        // getJob().getId() does not load the job: a Hibernate lazy proxy already knows its id.
        return new EventResponse(e.getId(), e.getJob().getId(), e.getEventTime(), e.getHost(),
                e.getSourceType(), e.getSeverity(), e.getEventType(), e.getSourceIp(), e.getUsername(),
                e.getHttpStatus(), e.getMessage(), e.getRawLine());
    }
}
