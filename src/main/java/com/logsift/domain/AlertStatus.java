package com.logsift.domain;

import java.util.Set;

/**
 * Alert life cycle. Allowed transitions:
 * <ul>
 *   <li>OPEN -> ACKNOWLEDGED or RESOLVED</li>
 *   <li>ACKNOWLEDGED -> OPEN or RESOLVED</li>
 *   <li>RESOLVED -> OPEN (re-open a closed alert)</li>
 * </ul>
 * Anything else (e.g. RESOLVED -> ACKNOWLEDGED) is rejected with 409 Conflict.
 */
public enum AlertStatus {
    OPEN,
    ACKNOWLEDGED,
    RESOLVED;

    public boolean canTransitionTo(AlertStatus target) {
        if (target == this) {
            return true; // idempotent: setting the same status again is harmless
        }
        return switch (this) {
            case OPEN -> Set.of(ACKNOWLEDGED, RESOLVED).contains(target);
            case ACKNOWLEDGED -> Set.of(OPEN, RESOLVED).contains(target);
            case RESOLVED -> target == OPEN;
        };
    }

    /** Statuses that still need attention; new detections are merged into these. */
    public static Set<AlertStatus> active() {
        return Set.of(OPEN, ACKNOWLEDGED);
    }
}
