package com.logsift.domain;

import com.logsift.exception.InvalidStatusTransitionException;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.LocalDateTime;

/**
 * A rule hit: "rule X fired for source IP Y between firstSeen and lastSeen".
 * Changes made to a managed Alert inside a @Transactional method are written to the
 * database automatically at commit (Hibernate "dirty checking"), so no explicit save
 * is needed after merge() or changeStatus().
 */
@Entity
@Table(name = "alerts")
public class Alert {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "rule_name", nullable = false, length = 50)
    private String ruleName;

    @Column(name = "source_ip", nullable = false, length = 45)
    private String sourceIp;

    @Column(nullable = false, length = 500)
    private String description;

    @Column(name = "first_seen", nullable = false)
    private LocalDateTime firstSeen;

    @Column(name = "last_seen", nullable = false)
    private LocalDateTime lastSeen;

    @Column(name = "event_count", nullable = false)
    private int eventCount;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private AlertStatus status;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt;

    protected Alert() {
    }

    public static Alert open(String ruleName, String sourceIp, String description,
                             LocalDateTime firstSeen, LocalDateTime lastSeen, int eventCount,
                             LocalDateTime now) {
        Alert alert = new Alert();
        alert.ruleName = ruleName;
        alert.sourceIp = sourceIp;
        alert.description = description;
        alert.firstSeen = firstSeen;
        alert.lastSeen = lastSeen;
        alert.eventCount = eventCount;
        alert.status = AlertStatus.OPEN;
        alert.createdAt = now;
        alert.updatedAt = now;
        return alert;
    }

    /**
     * Widen this alert to also cover a new, overlapping detection of the same incident.
     * eventCount takes the larger value: the newer detection was computed from all
     * stored events for the IP, so it already includes the events counted before.
     */
    public void merge(LocalDateTime otherFirstSeen, LocalDateTime otherLastSeen, int otherCount,
                      LocalDateTime now) {
        if (otherFirstSeen.isBefore(firstSeen)) {
            firstSeen = otherFirstSeen;
        }
        if (otherLastSeen.isAfter(lastSeen)) {
            lastSeen = otherLastSeen;
        }
        eventCount = Math.max(eventCount, otherCount);
        updatedAt = now;
    }

    /** @throws InvalidStatusTransitionException if the life cycle does not allow the transition */
    public void changeStatus(AlertStatus target, LocalDateTime now) {
        if (!status.canTransitionTo(target)) {
            throw new InvalidStatusTransitionException(
                    "Cannot change alert status from " + status + " to " + target);
        }
        status = target;
        updatedAt = now;
    }

    public Long getId() { return id; }
    public String getRuleName() { return ruleName; }
    public String getSourceIp() { return sourceIp; }
    public String getDescription() { return description; }
    public LocalDateTime getFirstSeen() { return firstSeen; }
    public LocalDateTime getLastSeen() { return lastSeen; }
    public int getEventCount() { return eventCount; }
    public AlertStatus getStatus() { return status; }
    public LocalDateTime getCreatedAt() { return createdAt; }
    public LocalDateTime getUpdatedAt() { return updatedAt; }
}
