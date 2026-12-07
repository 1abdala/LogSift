package com.logsift.rule;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;

/**
 * Strategy interface for detection rules. DetectionService loads the events each rule
 * selects and calls evaluate() per source IP. Rules are pure logic with no database
 * access, which makes them easy to unit-test.
 */
public interface DetectionRule {

    /** Stable identifier stored in alerts.rule_name, e.g. SSH_BRUTE_FORCE. */
    String name();

    /** Human-readable explanation stored on the alert. */
    String description();

    boolean enabled();

    EventSelector selector();

    Duration window();

    /**
     * @param sourceIp the IP all timestamps belong to
     * @param times    timestamps of the selected events from that IP (any order)
     * @return zero or more detections (separate bursts produce separate detections)
     */
    List<Detection> evaluate(String sourceIp, List<LocalDateTime> times);
}
