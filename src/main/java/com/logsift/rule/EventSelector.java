package com.logsift.rule;

import com.logsift.domain.EventType;

/**
 * Which stored events a rule looks at.
 *
 * @param eventType  required event type
 * @param httpStatus optional HTTP status filter, null = any
 */
public record EventSelector(EventType eventType, Integer httpStatus) {
}
