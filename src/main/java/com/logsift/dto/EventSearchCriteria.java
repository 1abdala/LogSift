package com.logsift.dto;

import com.logsift.domain.EventType;
import com.logsift.domain.Severity;
import com.logsift.domain.SourceType;
import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.format.annotation.DateTimeFormat;

import java.time.LocalDateTime;

/**
 * Query parameters of GET /api/events (and the events web page), bound by Spring from
 * ?from=...&severity=... into this record's constructor. All filters are optional.
 * Bean Validation annotations are checked because the controller marks it @Valid;
 * violations become a 400 response with one entry per invalid field.
 */
public record EventSearchCriteria(
        @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime from,
        @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime to,
        Severity severity,
        SourceType sourceType,
        EventType eventType,
        @Size(max = 45) @Pattern(regexp = "[0-9A-Fa-f:.]+", message = "must be an IPv4 or IPv6 address")
        String sourceIp,
        @Size(max = 100) String username,
        @Size(max = 200) String keyword,
        @Min(0) Integer page,
        @Min(1) @Max(200) Integer size,
        @Pattern(regexp = "eventTime|severity|sourceIp|username|httpStatus|sourceType",
                message = "must be one of eventTime, severity, sourceIp, username, httpStatus, sourceType")
        String sort,
        @Pattern(regexp = "(?i)asc|desc", message = "must be asc or desc")
        String direction) {

    public static final int DEFAULT_SIZE = 50;

    /**
     * Compact constructor: applies defaults. HTML forms send empty strings for empty
     * inputs, so blank text is normalised to null ("no filter").
     */
    public EventSearchCriteria {
        sourceIp = blankToNull(sourceIp);
        username = blankToNull(username);
        keyword = blankToNull(keyword);
        sort = blankToNull(sort) == null ? "eventTime" : sort;
        direction = blankToNull(direction) == null ? "desc" : direction;
        page = page == null ? 0 : page;
        size = size == null ? DEFAULT_SIZE : size;
    }

    public static EventSearchCriteria empty() {
        return new EventSearchCriteria(null, null, null, null, null, null, null, null, null, null, null, null);
    }

    /** Cross-field rule; reported as field "timeRangeValid". */
    @AssertTrue(message = "'from' must not be after 'to'")
    public boolean isTimeRangeValid() {
        return from == null || to == null || !from.isAfter(to);
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }
}
