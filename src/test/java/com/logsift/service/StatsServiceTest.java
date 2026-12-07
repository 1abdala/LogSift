package com.logsift.service;

import com.logsift.domain.Severity;
import com.logsift.dto.StatsResponse;
import com.logsift.repository.StatsRepository;
import com.logsift.repository.StatsRepository.Count;
import com.logsift.repository.StatsRepository.HourCount;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class StatsServiceTest {

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-07T10:00:00Z"), ZoneOffset.UTC);

    @Mock
    private StatsRepository repo;

    private StatsService service;

    @BeforeEach
    void setUp() {
        service = new StatsService(repo, CLOCK);
        when(repo.totalEvents()).thenReturn(10L);
        when(repo.countBySeverity()).thenReturn(Map.of("WARNING", 7L, "INFO", 3L));
        when(repo.topSourceIps(10)).thenReturn(List.of(new Count("203.0.113.77", 6L)));
        when(repo.loginCounts()).thenReturn(Map.of("LOGIN_FAILURE", 4L));
    }

    @Test
    void fillsMissingSeveritiesHoursAndLoginTypesWithZero() {
        LocalDate day = LocalDate.of(2026, 3, 5);
        when(repo.eventsPerHour(day.atStartOfDay(), day.plusDays(1).atStartOfDay()))
                .thenReturn(List.of(new HourCount(14, 9L), new HourCount(23, 1L)));

        StatsResponse stats = service.stats(day);

        assertThat(stats.eventsBySeverity()).containsExactly(
                Map.entry(Severity.INFO, 3L), Map.entry(Severity.WARNING, 7L), Map.entry(Severity.ERROR, 0L));
        assertThat(stats.logins()).isEqualTo(new StatsResponse.LoginStats(4, 0));
        assertThat(stats.eventsPerHour()).hasSize(24);
        assertThat(stats.eventsPerHour().get(14).count()).isEqualTo(9);
        assertThat(stats.eventsPerHour().get(23).count()).isEqualTo(1);
        assertThat(stats.eventsPerHour().get(0).count()).isZero();
        assertThat(stats.topSourceIps()).containsExactly(new StatsResponse.IpCount("203.0.113.77", 6));
    }

    @Test
    void defaultDayIsTheDayOfTheNewestEvent() {
        when(repo.latestEventTime()).thenReturn(Optional.of(LocalDateTime.of(2026, 3, 5, 18, 30)));

        StatsResponse stats = service.stats(null);

        assertThat(stats.day()).isEqualTo(LocalDate.of(2026, 3, 5));
        // Half-open range [Mar 5 00:00, Mar 6 00:00)
        verify(repo).eventsPerHour(LocalDateTime.of(2026, 3, 5, 0, 0), LocalDateTime.of(2026, 3, 6, 0, 0));
    }

    @Test
    void defaultDayIsTodayWhenThereAreNoEvents() {
        when(repo.latestEventTime()).thenReturn(Optional.empty());

        assertThat(service.stats(null).day()).isEqualTo(LocalDate.of(2026, 12, 7));
    }
}
