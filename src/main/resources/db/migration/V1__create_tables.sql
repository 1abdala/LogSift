-- V1: initial LogSift schema.
-- Flyway runs this exactly once and records it in flyway_schema_history.
-- Never edit this file after it has been applied: add V2__..., V3__... instead.
--
-- Conventions:
--  * All DATETIME values are UTC. DATETIME(3) keeps milliseconds.
--  * Enums are stored as VARCHAR (not MySQL ENUM) so adding a value never needs an ALTER TABLE.
--  * utf8mb4 so any character in a log line can be stored.

CREATE TABLE ingestion_jobs (
    id            BIGINT       NOT NULL AUTO_INCREMENT,
    file_name     VARCHAR(255) NOT NULL,
    source_type   VARCHAR(20)  NOT NULL,           -- AUTH_LOG | ACCESS_LOG
    status        VARCHAR(20)  NOT NULL,           -- RUNNING | COMPLETED | FAILED
    lines_read    INT          NOT NULL DEFAULT 0, -- non-blank lines seen
    lines_parsed  INT          NOT NULL DEFAULT 0, -- lines stored as events
    lines_failed  INT          NOT NULL DEFAULT 0, -- malformed lines (read = parsed + failed)
    error_sample  TEXT         NULL,               -- first few parse errors, for troubleshooting
    started_at    DATETIME(3)  NOT NULL,
    finished_at   DATETIME(3)  NULL,
    PRIMARY KEY (id),
    -- The jobs list is shown newest first.
    INDEX idx_jobs_started_at (started_at)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE log_events (
    id           BIGINT        NOT NULL AUTO_INCREMENT,
    job_id       BIGINT        NOT NULL,
    event_time   DATETIME(3)   NOT NULL,
    host         VARCHAR(255)  NULL,
    source_type  VARCHAR(20)   NOT NULL,
    severity     VARCHAR(10)   NOT NULL,          -- INFO | WARNING | ERROR
    event_type   VARCHAR(20)   NOT NULL,          -- LOGIN_FAILURE | LOGIN_SUCCESS | HTTP_REQUEST | OTHER
    source_ip    VARCHAR(45)   NULL,              -- 45 chars fits the longest IPv6 text form
    username     VARCHAR(100)  NULL,
    http_status  SMALLINT      NULL,              -- only for access logs
    message      VARCHAR(1000) NOT NULL,
    raw_line     TEXT          NOT NULL,          -- original line, kept for forensics
    PRIMARY KEY (id),
    CONSTRAINT fk_events_job FOREIGN KEY (job_id) REFERENCES ingestion_jobs (id),

    -- Time-range search and the default "newest first" sort; also the hourly stats query
    -- (WHERE event_time >= ? AND event_time < ?) is a range scan on this index.
    INDEX idx_events_time (event_time),

    -- Filter by source IP, results ordered by time. Because of the leftmost-prefix rule
    -- this composite index also serves queries on source_ip alone (top-10 IPs GROUP BY).
    INDEX idx_events_ip_time (source_ip, event_time),

    -- Filter by severity, ordered by time; also lets COUNT(*) ... GROUP BY severity
    -- be answered from the index alone.
    INDEX idx_events_severity_time (severity, event_time),

    -- Detection rules ask: "events of type X for these IPs between t1 and t2, ordered by IP, time".
    -- Equality columns first (event_type, source_ip), range/sort column last (event_time).
    INDEX idx_events_type_ip_time (event_type, source_ip, event_time),

    -- Supports the foreign key (InnoDB would create one anyway) and "events of job N" queries.
    INDEX idx_events_job (job_id)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE alerts (
    id           BIGINT       NOT NULL AUTO_INCREMENT,
    rule_name    VARCHAR(50)  NOT NULL,           -- SSH_BRUTE_FORCE | WEB_SCAN
    source_ip    VARCHAR(45)  NOT NULL,
    description  VARCHAR(500) NOT NULL,
    first_seen   DATETIME(3)  NOT NULL,
    last_seen    DATETIME(3)  NOT NULL,
    event_count  INT          NOT NULL,
    status       VARCHAR(20)  NOT NULL,           -- OPEN | ACKNOWLEDGED | RESOLVED
    created_at   DATETIME(3)  NOT NULL,
    updated_at   DATETIME(3)  NOT NULL,
    PRIMARY KEY (id),
    -- Alerts page: filter by status, newest activity first.
    INDEX idx_alerts_status_last_seen (status, last_seen),
    -- De-duplication lookup: "is there already an active alert for this rule + IP?"
    INDEX idx_alerts_rule_ip (rule_name, source_ip)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;
