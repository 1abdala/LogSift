package com.logsift.dto;

import com.logsift.domain.Severity;

import java.time.LocalDate;
import java.util.List;
import java.util.Map;

/**
 * Response of GET /api/stats.
 *
 * @param day           the day used for eventsPerHour (UTC)
 * @param eventsPerHour always 24 entries (hours 0-23), zero-filled
 */
public record StatsResponse(
        long totalEvents,
        Map<Severity, Long> eventsBySeverity,
        List<IpCount> topSourceIps,
        LoginStats logins,
        LocalDate day,
        List<HourCount> eventsPerHour) {

    public record IpCount(String sourceIp, long count) {
    }

    public record LoginStats(long failed, long successful) {
    }

    public record HourCount(int hour, long count) {
    }
}
