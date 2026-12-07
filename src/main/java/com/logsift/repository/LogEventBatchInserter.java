package com.logsift.repository;

import com.logsift.parser.ParsedEvent;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import java.sql.Types;
import java.util.List;

/**
 * Bulk insert of events with plain JDBC batching.
 * Why not repository.saveAll()? With @GeneratedValue(IDENTITY) Hibernate must run each
 * INSERT on its own to read back the generated id, so it cannot batch. Here one call
 * sends the whole batch; with rewriteBatchedStatements=true the MySQL driver turns it
 * into a single multi-row INSERT.
 */
@Repository
public class LogEventBatchInserter {

    private static final String INSERT_SQL = """
            INSERT INTO log_events
                (job_id, event_time, host, source_type, severity, event_type,
                 source_ip, username, http_status, message, raw_line)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """;

    private final JdbcTemplate jdbcTemplate;

    public LogEventBatchInserter(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public void insertAll(long jobId, List<ParsedEvent> events) {
        if (events.isEmpty()) {
            return;
        }
        // PreparedStatement parameters ("?") are sent separately from the SQL text,
        // so log content can never be interpreted as SQL (no SQL injection).
        jdbcTemplate.batchUpdate(INSERT_SQL, events, events.size(), (ps, e) -> {
            ps.setLong(1, jobId);
            ps.setObject(2, e.eventTime());
            ps.setString(3, e.host());
            ps.setString(4, e.sourceType().name());
            ps.setString(5, e.severity().name());
            ps.setString(6, e.eventType().name());
            ps.setString(7, e.sourceIp());
            ps.setString(8, e.username());
            if (e.httpStatus() == null) {
                ps.setNull(9, Types.SMALLINT);
            } else {
                ps.setInt(9, e.httpStatus());
            }
            ps.setString(10, e.message());
            ps.setString(11, e.rawLine());
        });
    }
}
