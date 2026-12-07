package com.logsift.service;

import com.logsift.domain.Severity;
import com.logsift.dto.StatsResponse;
import com.logsift.dto.StatsResponse.HourCount;
import com.logsift.dto.StatsResponse.IpCount;
import com.logsift.dto.StatsResponse.LoginStats;
import com.logsift.repository.StatsRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

@Service
public class StatsService {

    static final int TOP_IPS = 10;

    private final StatsRepository statsRepository;
    private final Clock clock;

    public StatsService(StatsRepository statsRepository, Clock clock) {
        this.statsRepository = statsRepository;
        this.clock = clock;
    }

    /**
     * @param day day for the hourly chart; null = the day of the newest event (or today if
     *            there are no events), so the chart is not empty right after uploading old logs.
     *            readOnly transaction: all queries see the same connection/snapshot.
     */
    @Transactional(readOnly = true)
    public StatsResponse stats(LocalDate day) {
        LocalDate chartDay = day != null ? day
                : statsRepository.latestEventTime().map(LocalDateTime::toLocalDate).orElse(LocalDate.now(clock));

        // EnumMap with every severity present (0 when missing) gives clients a fixed shape.
        Map<Severity, Long> bySeverity = new EnumMap<>(Severity.class);
        for (Severity s : Severity.values()) {
            bySeverity.put(s, 0L);
        }
        statsRepository.countBySeverity().forEach((name, count) -> bySeverity.put(Severity.valueOf(name), count));

        List<IpCount> topIps = statsRepository.topSourceIps(TOP_IPS).stream()
                .map(c -> new IpCount(c.key(), c.count()))
                .toList();

        Map<String, Long> logins = statsRepository.loginCounts();
        LoginStats loginStats = new LoginStats(
                logins.getOrDefault("LOGIN_FAILURE", 0L),
                logins.getOrDefault("LOGIN_SUCCESS", 0L));

        return new StatsResponse(statsRepository.totalEvents(), bySeverity, topIps, loginStats, chartDay,
                hourly(chartDay));
    }

    /** 24 buckets; hours missing from the SQL result (no events) stay 0. */
    private List<HourCount> hourly(LocalDate day) {
        long[] counts = new long[24];
        statsRepository.eventsPerHour(day.atStartOfDay(), day.plusDays(1).atStartOfDay())
                .forEach(h -> counts[h.hour()] = h.count());
        List<HourCount> result = new ArrayList<>(24);
        for (int hour = 0; hour < 24; hour++) {
            result.add(new HourCount(hour, counts[hour]));
        }
        return result;
    }
}
