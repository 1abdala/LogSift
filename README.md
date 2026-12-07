# LogSift

**Log ingestion, search and rule-based alerting**: a small SIEM-style tool written in Java 21 /
Spring Boot 3 with MySQL 8.

Upload Linux `auth.log` or Apache/Nginx access logs. LogSift parses every line into a normalised
event, stores it in MySQL, lets you search the events, and raises alerts for SSH brute-force
attempts and web vulnerability scanning.

![Dashboard](docs/screenshots/dashboard.png)

| Events search | Alerts |
|---|---|
| ![Events](docs/screenshots/events.png) | ![Alerts](docs/screenshots/alerts.png) |

---

## Contents

- [Features](#features)
- [Architecture](#architecture)
- [Database schema](#database-schema)
- [Getting started](#getting-started)
- [Running the tests](#running-the-tests)
- [API overview](#api-overview)
- [Detection rules](#detection-rules)
- [Project structure](#project-structure)
- [Design decisions](#design-decisions)
- [Known limitations](#known-limitations)
- [Debugging log](DEBUGGING.md)

## Features

- **Upload** log files through a REST endpoint (multipart) or a web form.
- **Two formats**: syslog / `auth.log` (sshd `Failed password`, `Accepted password|publickey`,
  `Invalid user`, any other syslog line) and Apache/Nginx **combined** access logs (also the
  shorter *common* format).
- **Malformed lines never abort an upload**: they are counted, and the first 5 are stored as an
  error sample with line numbers.
- **Ingestion jobs** record file name, format, lines read / parsed / failed, start and end time.
  Re-uploading an identical file is rejected (SHA-256 content hash).
- **Search API** with optional filters (time range, severity, source IP, username, format, event
  type, keyword), pagination, sorting, and clear 400 errors for bad input.
- **Detection rules** with thresholds in `application.yml`: SSH brute force (5 failures / 10 min)
  and web scanning (20 x HTTP 404 / 5 min). Alerts have the life cycle OPEN -> ACKNOWLEDGED -> RESOLVED.
- **Statistics**: counts by severity, top 10 source IPs, failed vs successful logins, events per hour.
- **Web pages** (Thymeleaf): upload + dashboard, searchable events table, alerts with status buttons.
- **Swagger UI** at <http://localhost:8080/swagger-ui.html>.

## Architecture

Layered: controllers handle HTTP only, services hold the logic, repositories talk to MySQL.
Parsers and rules are plain Java strategies with no framework or database code, so they are
unit-tested without Spring.

```mermaid
flowchart TB
    subgraph Clients
        B[Browser]
        C[REST client / curl / Swagger UI]
    end

    subgraph Web["Web layer"]
        WC["WebController<br/>(Thymeleaf pages)"]
        RC["REST controllers<br/>Ingestion · Event · Alert · Stats"]
        EH["GlobalExceptionHandler<br/>(@RestControllerAdvice → ApiError JSON)"]
    end

    subgraph Service["Service layer"]
        IS[IngestionService]
        DS[DetectionService]
        AS[AlertService]
        ES[EventSearchService]
        SS[StatsService]
    end

    subgraph Strategies
        PF[LogParserFactory] --> AP[AuthLogParser]
        PF --> XP[AccessLogParser]
        R1[BruteForceRule]
        R2[WebScanRule]
    end

    subgraph Data["Repository layer"]
        JPA["Spring Data JPA repositories<br/>(reads, jobs, alerts)"]
        BI["LogEventBatchInserter<br/>(JDBC batch insert)"]
        SR["StatsRepository<br/>(SQL GROUP BY)"]
    end

    DB[("MySQL 8<br/>schema managed by Flyway")]

    B --> WC
    C --> RC
    RC -.errors.-> EH
    WC --> IS & ES & AS & SS
    RC --> IS & ES & AS & SS
    IS --> PF
    IS --> BI
    IS --> DS
    DS --> R1 & R2
    DS --> AS
    ES --> JPA
    AS --> JPA
    SS --> SR
    JPA & BI & SR --> DB
```

### What happens on upload

```mermaid
sequenceDiagram
    participant Client
    participant IC as IngestionController
    participant IS as IngestionService
    participant P as LogParser (strategy)
    participant DB as MySQL
    participant DS as DetectionService

    Client->>IC: POST /api/uploads (file, sourceType)
    IC->>IS: ingest(name, type, file)
    IS->>IS: SHA-256 of content
    IS->>DB: duplicate? (unique content_sha256)
    IS->>DB: INSERT ingestion_jobs (RUNNING)
    loop every line (streamed)
        IS->>P: parse(line)
        P-->>IS: Success(event) | Failure(reason)
        IS->>DB: every 500 events: batch INSERT log_events
    end
    IS->>DB: UPDATE job (COMPLETED, counters, error sample)
    IS->>DS: runForJob(jobId)
    DS->>DB: candidate events for the job's IPs and time range
    DS->>DS: sliding-window rules per IP
    DS->>DB: INSERT or merge alerts (one transaction)
    IC-->>Client: 201 Created + Location: /api/jobs/{id}
```

## Database schema

Created only by Flyway migrations in `src/main/resources/db/migration`
(`V1__create_tables.sql`, `V2__add_job_content_hash.sql`). Hibernate runs with
`ddl-auto: validate`: it checks that the entities match the tables and never changes the schema.

```mermaid
erDiagram
    ingestion_jobs ||--o{ log_events : "job_id (FK)"
    ingestion_jobs {
        BIGINT id PK
        VARCHAR file_name
        VARCHAR source_type "AUTH_LOG | ACCESS_LOG"
        CHAR content_sha256 UK "nullable"
        VARCHAR status "RUNNING | COMPLETED | FAILED"
        INT lines_read
        INT lines_parsed
        INT lines_failed
        TEXT error_sample
        DATETIME started_at
        DATETIME finished_at
    }
    log_events {
        BIGINT id PK
        BIGINT job_id FK
        DATETIME event_time "UTC"
        VARCHAR host
        VARCHAR source_type
        VARCHAR severity "INFO | WARNING | ERROR"
        VARCHAR event_type "LOGIN_FAILURE | LOGIN_SUCCESS | HTTP_REQUEST | OTHER"
        VARCHAR source_ip
        VARCHAR username
        SMALLINT http_status "nullable"
        VARCHAR message
        TEXT raw_line
    }
    alerts {
        BIGINT id PK
        VARCHAR rule_name
        VARCHAR source_ip
        VARCHAR description
        DATETIME first_seen
        DATETIME last_seen
        INT event_count
        VARCHAR status "OPEN | ACKNOWLEDGED | RESOLVED"
        DATETIME created_at
        DATETIME updated_at
    }
```

`alerts` has no foreign key to events: an alert summarises a time range for an IP, and the events
behind it can be found with a search (`sourceIp` + `from` / `to`). The alerts page links to that search.

### Indexes and why each exists

| Index | Columns | Serves |
|---|---|---|
| `idx_events_time` | `event_time` | Time-range search, default "newest first" sort, events-per-hour stats (range scan). |
| `idx_events_ip_time` | `source_ip, event_time` | "Events from this IP", ordered by time. Leftmost-prefix rule: also serves `source_ip` alone, e.g. top-10 IPs `GROUP BY source_ip`. |
| `idx_events_severity_time` | `severity, event_time` | Severity filter + time sort; `COUNT(*) GROUP BY severity` can be answered from the index alone (`EXPLAIN` shows `Using index`). |
| `idx_events_type_ip_time` | `event_type, source_ip, event_time` | Detection rules: equality on type and IP, then range/order on time. Equality columns first, range column last. |
| `idx_events_job` | `job_id` | Foreign key (InnoDB requires an index) and "events of job N". |
| `idx_alerts_status_last_seen` | `status, last_seen` | Alerts page filtered by status, newest activity first. |
| `idx_alerts_rule_ip` | `rule_name, source_ip` | Duplicate check before creating an alert. |
| `uk_jobs_content_sha256` | `content_sha256` (UNIQUE) | Rejecting duplicate uploads, even under concurrency. |

Each index speeds up reads but costs disk space and slows every `INSERT` a little, because all
indexes must be updated. For an append-heavy log table that is the main trade-off, so only
indexes backed by a real query exist.

> To see the plans: `EXPLAIN SELECT ...` in `docker exec -it logsift-mysql mysql -u logsift -p logsift`.
> With the ~70 sample rows MySQL often prefers a full scan, because the table is too small for an
> index to pay off. The difference shows up with realistic volumes.

## Getting started

### Prerequisites

- **JDK 21** (e.g. Eclipse Temurin 21)
- **Docker Desktop** (for MySQL and for the integration tests)
- No Maven install needed: use the included Maven wrapper (`mvnw` / `mvnw.cmd`).

### 1. Configure credentials

```bash
cp .env.example .env      # Windows: copy .env.example .env
# edit .env and set your own passwords
```

`.env` is git-ignored. It is read by Docker Compose (to create the database) **and** by Spring Boot
(`spring.config.import: optional:file:.env[.properties]`). Real environment variables take precedence.

### 2. Start MySQL

```bash
docker compose up -d
docker compose ps          # wait until logsift-mysql is "healthy"
```

### 3. Run the application

```bash
./mvnw spring-boot:run     # Windows: .\mvnw.cmd spring-boot:run
```

On startup Flyway applies the migrations. Then open:

- Web UI: <http://localhost:8080/>
- Swagger UI: <http://localhost:8080/swagger-ui.html>

### 4. Try it with the sample data

The `samples/` folder contains small **synthetic** logs. They use only the documentation IP
ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, RFC 5737) and made-up user names.

| File | Lines | Contents |
|---|---|---|
| `samples/auth.log` | 28 | Normal logins, sudo/cron lines, a **brute-force attack** from `203.0.113.45` (8 failures in 3 min), a slow attacker below the threshold (`198.51.100.77`, 6 failures 4 min apart), and 3 malformed lines (garbage, truncated, `Feb 30`). |
| `samples/access.log` | 45 | Normal traffic, one HTTP 500, a timestamp in `+0200`, a **scanner** `203.0.113.77` (25 x 404 in 72 s), a client with only 6 x 404 (no alert), and 3 malformed lines. |

```bash
curl -F file=@samples/auth.log   -F sourceType=AUTH_LOG   http://localhost:8080/api/uploads
curl -F file=@samples/access.log -F sourceType=ACCESS_LOG http://localhost:8080/api/uploads
curl "http://localhost:8080/api/alerts"
```

Expected: 25/28 and 42/45 lines parsed, and two alerts: `SSH_BRUTE_FORCE` for `203.0.113.45`
(8 events) and `WEB_SCAN` for `203.0.113.77` (25 events).

## Running the tests

```bash
./mvnw test      # unit tests only: fast, no Docker needed
./mvnw verify    # unit + integration tests (needs Docker running)
```

| Kind | Where | What |
|---|---|---|
| Parser unit tests | `parser/*Test` | Valid lines, IPv6, year inference (incl. Feb 29), escaped quotes, time-zone offsets, malformed and edge-case lines. |
| Rule unit tests | `rule/*Test` | Exact threshold (4 vs 5, 19 vs 20), window boundary (exactly 10:00 fires, 10:01 does not), merged long attacks, separate bursts, unordered input. |
| Service unit tests (Mockito) | `service/*Test` | Counting and batching (500, 500, 1), error samples, failure handling, duplicate uploads, alert merging, stats zero-filling. |
| Domain tests | `domain/AlertTest` | Alert status transitions and merge rules. |
| Integration tests (Testcontainers) | `integration/LogSiftIT` | Real MySQL 8.4 in Docker: upload both samples, then query events, alerts and stats; alert life cycle; duplicate upload; UTC round trip; error format; session cookie handling (real Tomcat). |

Unit tests run with **Surefire** (`*Test`), integration tests with **Failsafe** (`*IT`), so
`mvn test` stays fast and Docker-free.

## API overview

Full interactive documentation: **Swagger UI** at `/swagger-ui.html` (OpenAPI JSON at `/v3/api-docs`).

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/uploads` | Upload a file (`multipart/form-data`: `file`, `sourceType` = `AUTH_LOG` \| `ACCESS_LOG`). `201` + `Location`; `409` if the identical file was already uploaded. |
| `GET` | `/api/jobs` | Ingestion jobs, newest first (`page`, `size` <= 100). |
| `GET` | `/api/jobs/{id}` | One ingestion job, including its error sample. |
| `GET` | `/api/events` | Search events. Filters: `from`, `to` (ISO-8601, UTC), `severity`, `sourceType`, `eventType`, `sourceIp`, `username`, `keyword`. Paging: `page`, `size` (1-200). Sorting: `sort` = `eventTime` \| `severity` \| `sourceIp` \| `username` \| `httpStatus` \| `sourceType`, `direction` = `asc` \| `desc`. |
| `GET` | `/api/alerts` | Alerts, most recent activity first; optional `status`. |
| `GET` | `/api/alerts/{id}` | One alert. |
| `PATCH` | `/api/alerts/{id}/status` | Body `{"status": "ACKNOWLEDGED"}`. `409` for a forbidden transition (e.g. RESOLVED -> ACKNOWLEDGED). |
| `GET` | `/api/stats` | Counts by severity, top 10 IPs, failed vs successful logins, events per hour for `date` (default: day of the newest event). |

Example search:

```bash
curl "http://localhost:8080/api/events?sourceIp=203.0.113.45&eventType=LOGIN_FAILURE&sort=eventTime&direction=asc"
```

Every error has the same JSON shape:

```json
{
  "timestamp": "2026-12-07T06:57:18.187Z",
  "status": 400,
  "error": "Bad Request",
  "message": "Validation failed",
  "path": "/api/events",
  "fieldErrors": [
    { "field": "size", "message": "must be less than or equal to 200" },
    { "field": "sourceIp", "message": "must be an IPv4 or IPv6 address" }
  ]
}
```

## Detection rules

Both rules share one algorithm (`SlidingWindowRule`) and differ only in which events they count:

| Rule | Counts | Default |
|---|---|---|
| `SSH_BRUTE_FORCE` | `event_type = LOGIN_FAILURE` | 5 within 10 minutes |
| `WEB_SCAN` | `event_type = HTTP_REQUEST` and `http_status = 404` | 20 within 5 minutes |

**Algorithm.** For each source IP, sort the timestamps and slide a window with two pointers: for
every event `end`, advance `start` until `t[end] - t[start] <= window`. If the window holds at
least `threshold` events, the rule fires. Overlapping qualifying windows are merged into **one**
detection, so a 30-minute attack is one alert, not 26. Linear time after sorting. The boundary is
inclusive: 5 failures spanning exactly 10:00 fire, 10:01 does not (both are unit-tested).

**When.** After each upload, for the IPs in that upload, over the upload's time range widened by
the window on both sides, so an attack split across two uploads is still seen.

**De-duplication.** If an OPEN or ACKNOWLEDGED alert of the same rule and IP overlaps the new
detection (within one window), it is widened instead of creating a duplicate. RESOLVED alerts are
never reused: a new attack after resolution opens a new alert.

**Configuration** (`application.yml`), no code change needed:

```yaml
logsift:
  rules:
    brute-force: { enabled: true, threshold: 5,  window: 10m }
    web-scan:    { enabled: true, threshold: 20, window: 5m }
```

Values are validated at startup (`@Validated`, e.g. `threshold >= 2`) and can be overridden
with environment variables such as `LOGSIFT_RULES_BRUTEFORCE_THRESHOLD=10`.

## Project structure

```
src/main/java/com/logsift
├── LogSiftApplication.java
├── config/       ClockConfig, OpenApiConfig, RuleProperties (@ConfigurationProperties)
├── controller/   REST controllers: Ingestion, Event, Alert, Stats
├── web/          WebController (Thymeleaf pages)
├── service/      IngestionService, DetectionService, AlertService, EventSearchService,
│                 JobService, StatsService, EventSpecifications (dynamic WHERE)
├── parser/       LogParser (strategy), AuthLogParser, AccessLogParser, LogParserFactory,
│                 ParseResult (sealed: Success | Failure), ParsedEvent
├── rule/         DetectionRule (strategy), SlidingWindowRule (template), BruteForceRule, WebScanRule
├── repository/   Spring Data JPA repositories, LogEventBatchInserter (JDBC), StatsRepository (SQL)
├── domain/       JPA entities IngestionJob, LogEvent, Alert + enums
├── dto/          API request/response records (entities are never exposed)
└── exception/    GlobalExceptionHandler, ApiError and custom exceptions
src/main/resources
├── application.yml
├── db/migration/ V1__create_tables.sql, V2__add_job_content_hash.sql
├── templates/    upload.html, events.html, alerts.html, fragments.html, error.html
└── static/css/   app.css
samples/          synthetic auth.log and access.log
```

## Design decisions

- **Flyway instead of Hibernate auto-DDL.** The schema is versioned, reviewable SQL that runs the
  same way everywhere. Hibernate only *validates* it at startup. Schema changes are new files
  (`V2__...`); applied migrations are never edited.
- **Enums stored as `VARCHAR`, not MySQL `ENUM`.** Adding a value is a code change, not an `ALTER TABLE`.
  `@Enumerated(STRING)` stores names, not ordinals, so reordering the Java enum is safe.
- **Classify once at parse time (`event_type`).** Rules and stats filter on an indexed column
  instead of `message LIKE 'Failed password%'` on every query.
- **JPA for reads, JDBC batching for event inserts.** With `IDENTITY` ids Hibernate must insert rows
  one by one to read back each id, so it cannot batch. `JdbcTemplate.batchUpdate` plus
  `rewriteBatchedStatements=true` sends one multi-row `INSERT` per 500 events.
- **No single transaction around an upload.** A huge file in one transaction would hold locks
  and undo log for minutes. The job row is saved first, batches commit independently, and the
  job's final status (COMPLETED / FAILED) says whether the data is complete. Detection then runs
  in one transaction, so a run stores either all of its alerts or none.
- **Parsers never throw for bad input.** `ParseResult` is a sealed interface (`Success | Failure`);
  the ingestion loop uses an exhaustive pattern-matching `switch`, so the compiler guarantees
  both cases are handled. Lines are streamed (`BufferedReader.readLine`), so memory use does not
  grow with the file size.
- **Strategy + Factory.** `LogParser` and `DetectionRule` are interfaces; Spring injects every
  implementation as a `List`, so a new format or rule is one new `@Component` class.
- **Injected `Clock`.** Year inference for syslog and all timestamps use a `Clock` bean, so tests
  use a fixed time.
- **Times are UTC `LocalDateTime`.** Access-log offsets are converted to UTC at parse time;
  syslog lines (no zone) are assumed to be UTC. `hibernate.jdbc.time_zone` is deliberately *not*
  set: with `LocalDateTime` it would make Hibernate shift values that plain JDBC writes unshifted.
  An integration test checks the round trip while the JVM itself runs in UTC+8.
- **Rules are pure functions** (`evaluate(ip, timestamps)`), with no database access, so they
  are tested exhaustively without Spring or MySQL.
- **DTOs (Java records) at the API boundary.** Entities stay internal: no lazy-loading surprises
  during JSON serialisation, and the database can change without breaking clients.
- **One error format** via `@RestControllerAdvice`. Unknown errors are logged with a stack trace
  but return a generic 500 message, so internals never leak to clients.
- **`open-in-view: false`.** All database access happens inside service methods, never lazily
  while rendering a response.
- **Server-side rendering with escaping.** Log content is attacker-controlled (a request path can
  contain `<script>`). Thymeleaf `th:text` HTML-escapes everything; `th:utext` is never used.
- **Post/Redirect/Get** for the web forms, and cookie-only session tracking (see DEBUGGING.md #3).

## Known limitations

- **No authentication or authorisation**, and the web forms have no CSRF protection. Run locally
  only; a real deployment needs Spring Security (login, roles, CSRF tokens).
- **Synchronous ingestion.** The upload request waits until parsing and detection finish (fine
  for files of a few MB, max 50 MB). A production system would ingest asynchronously or from a
  stream (syslog receiver, agents, a message queue).
- **Detection runs only after an upload** and only for IPs in that upload; there is no
  real-time or scheduled detection across all data. Concurrent uploads for the same IP could
  create two alerts for one incident (no locking). When alerts are merged, `event_count` takes
  the larger count, which is an approximation.
- **Duplicate protection covers identical files only.** Overlapping files (for example a log
  rotated after more lines were appended) still store the shared lines twice. Events already
  inserted by a FAILED job stay in the database, so retrying that file duplicates them.
- **Syslog format support** is the classic BSD format (`Mar  5 14:02:11 host proc[pid]: msg`):
  the year is inferred, the time zone is assumed to be UTC, and RFC 5424 / ISO-8601 syslog
  timestamps are not parsed (those lines are reported as malformed). Access logs contain no host
  name, so `host` is empty for them.
- **Keyword search** uses `LIKE '%keyword%'`, which cannot use a B-tree index. Fine for this size;
  at scale use a MySQL `FULLTEXT` index or a search engine. Paging also runs a `COUNT(*)`, which
  gets expensive on very large tables.
- **Statistics are computed over all stored events** on every request; at scale they would need
  pre-aggregated tables or a mandatory time range.
- **Validation**: when a value cannot even be converted (e.g. `severity=LOUD`), Spring cannot
  construct the search object, so the other fields of that request are not validated in the
  same response.
- IP addresses are stored as text without normalisation (`2001:db8::1` and `2001:0db8::1` count
  as different IPs).
- Flyway logs a warning that MySQL 8.4 is newer than the versions it was tested with; migrations
  work correctly.

See [DEBUGGING.md](DEBUGGING.md) for the bugs found during development and how they were fixed.
