package com.logsift.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import org.hibernate.annotations.Immutable;

import java.time.LocalDateTime;

/**
 * One parsed log line. Used for READING (search); events are INSERTED in bulk with JDBC
 * batching (see LogEventBatchInserter), because Hibernate cannot batch inserts for
 * IDENTITY ids. @Immutable tells Hibernate events are never updated, so it skips
 * dirty-checking them.
 */
@Entity
@Immutable
@Table(name = "log_events")
public class LogEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /**
     * Many events belong to one job. LAZY: loading an event does not load its job
     * unless job fields are accessed. There is deliberately no @OneToMany List<LogEvent>
     * on IngestionJob: a job can have millions of events and that collection must never
     * be loaded into memory.
     */
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "job_id", nullable = false)
    private IngestionJob job;

    @Column(name = "event_time", nullable = false)
    private LocalDateTime eventTime;

    private String host;

    @Enumerated(EnumType.STRING)
    @Column(name = "source_type", nullable = false)
    private SourceType sourceType;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Severity severity;

    @Enumerated(EnumType.STRING)
    @Column(name = "event_type", nullable = false)
    private EventType eventType;

    @Column(name = "source_ip")
    private String sourceIp;

    private String username;

    @Column(name = "http_status", columnDefinition = "SMALLINT")
    private Integer httpStatus;

    @Column(nullable = false, length = 1000)
    private String message;

    @Column(name = "raw_line", nullable = false, columnDefinition = "TEXT")
    private String rawLine;

    protected LogEvent() {
    }

    public Long getId() { return id; }
    public IngestionJob getJob() { return job; }
    public LocalDateTime getEventTime() { return eventTime; }
    public String getHost() { return host; }
    public SourceType getSourceType() { return sourceType; }
    public Severity getSeverity() { return severity; }
    public EventType getEventType() { return eventType; }
    public String getSourceIp() { return sourceIp; }
    public String getUsername() { return username; }
    public Integer getHttpStatus() { return httpStatus; }
    public String getMessage() { return message; }
    public String getRawLine() { return rawLine; }
}
