package com.logsift.repository;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Aggregate queries for the dashboard, written as plain SQL so the GROUP BY logic is visible.
 * Aggregation happens in MySQL: only a handful of result rows travel to Java, never the
 * raw events.
 */
@Repository
public class StatsRepository {

    public record Count(String key, long count) {
    }

    public record HourCount(int hour, long count) {
    }

    private final JdbcTemplate jdbc;

    public StatsRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public long totalEvents() {
        Long total = jdbc.queryForObject("SELECT COUNT(*) FROM log_events", Long.class);
        return total == null ? 0 : total;
    }

    /**
     * GROUP BY severity puts all rows with the same severity into one group; COUNT(*) then
     * counts each group. Result: at most 3 rows (INFO, WARNING, ERROR).
     * Index idx_events_severity_time starts with severity, so MySQL can count by scanning
     * the (small) index instead of the table rows.
     */
    public Map<String, Long> countBySeverity() {
        Map<String, Long> result = new LinkedHashMap<>();
        jdbc.query("""
                SELECT severity, COUNT(*) AS cnt
                FROM log_events
                GROUP BY severity
                """, rs -> {
            result.put(rs.getString("severity"), rs.getLong("cnt"));
        });
        return result;
    }

    /**
     * Top N source IPs by number of events. GROUP BY source_ip produces one row per IP,
     * ORDER BY cnt DESC sorts the groups, LIMIT keeps the first N.
     * WHERE source_ip IS NOT NULL drops events without an IP (e.g. cron lines);
     * the tie-breaker on source_ip makes the order deterministic.
     */
    public List<Count> topSourceIps(int limit) {
        return jdbc.query("""
                SELECT source_ip, COUNT(*) AS cnt
                FROM log_events
                WHERE source_ip IS NOT NULL
                GROUP BY source_ip
                ORDER BY cnt DESC, source_ip
                LIMIT ?
                """, (rs, row) -> new Count(rs.getString("source_ip"), rs.getLong("cnt")), limit);
    }

    /**
     * Failed vs successful logins: filter to the two login types first (WHERE), then group.
     * Uses the event_type prefix of idx_events_type_ip_time.
     */
    public Map<String, Long> loginCounts() {
        Map<String, Long> result = new LinkedHashMap<>();
        jdbc.query("""
                SELECT event_type, COUNT(*) AS cnt
                FROM log_events
                WHERE event_type IN ('LOGIN_FAILURE', 'LOGIN_SUCCESS')
                GROUP BY event_type
                """, rs -> {
            result.put(rs.getString("event_type"), rs.getLong("cnt"));
        });
        return result;
    }

    /**
     * Events per hour of one day: [dayStart, dayEnd) is a half-open range, so an event at
     * exactly midnight belongs to the next day only. Filtering with a range on the bare column
     * (instead of WHERE DATE(event_time) = ?) keeps the condition "sargable": MySQL can use
     * idx_events_time for a range scan. Wrapping the column in a function would force a full scan.
     * Hours without events return no row; the service fills them with 0.
     */
    public List<HourCount> eventsPerHour(LocalDateTime dayStart, LocalDateTime dayEnd) {
        return jdbc.query("""
                SELECT HOUR(event_time) AS hr, COUNT(*) AS cnt
                FROM log_events
                WHERE event_time >= ? AND event_time < ?
                GROUP BY HOUR(event_time)
                ORDER BY hr
                """, (rs, row) -> new HourCount(rs.getInt("hr"), rs.getLong("cnt")), dayStart, dayEnd);
    }

    /** Used to choose a sensible default day: the day of the newest event. */
    public Optional<LocalDateTime> latestEventTime() {
        return Optional.ofNullable(jdbc.queryForObject("SELECT MAX(event_time) FROM log_events", LocalDateTime.class));
    }
}
