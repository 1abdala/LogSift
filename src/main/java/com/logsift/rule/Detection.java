package com.logsift.rule;

import java.time.LocalDateTime;

/** One incident found by a rule: a burst of matching events from one source IP. */
public record Detection(
        String ruleName,
        String sourceIp,
        LocalDateTime firstSeen,
        LocalDateTime lastSeen,
        int eventCount) {
}
