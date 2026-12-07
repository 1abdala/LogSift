package com.logsift.service;

import com.logsift.config.RuleProperties;
import com.logsift.config.RuleProperties.RuleConfig;
import com.logsift.domain.EventType;
import com.logsift.repository.LogEventRepository;
import com.logsift.repository.LogEventRepository.IpTime;
import com.logsift.repository.LogEventRepository.TimeRange;
import com.logsift.rule.BruteForceRule;
import com.logsift.rule.Detection;
import com.logsift.rule.WebScanRule;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class DetectionServiceTest {

    private static final LocalDateTime T0 = LocalDateTime.of(2026, 3, 5, 14, 0);

    @Mock
    private LogEventRepository eventRepository;
    @Mock
    private AlertService alertService;

    private BruteForceRule bruteForce;
    private DetectionService detectionService;

    @BeforeEach
    void setUp() {
        RuleProperties props = new RuleProperties(
                new RuleConfig(true, 5, Duration.ofMinutes(10)),
                new RuleConfig(false, 20, Duration.ofMinutes(5))); // web scan disabled
        bruteForce = new BruteForceRule(props);
        detectionService = new DetectionService(List.of(bruteForce, new WebScanRule(props)), eventRepository, alertService);
    }

    private static IpTime row(String ip, LocalDateTime t) {
        return new IpTime() {
            public String getSourceIp() { return ip; }
            public LocalDateTime getEventTime() { return t; }
        };
    }

    private void jobHasRange(LocalDateTime min, LocalDateTime max) {
        when(eventRepository.findTimeRangeByJobId(1L)).thenReturn(new TimeRange() {
            public LocalDateTime getMinTime() { return min; }
            public LocalDateTime getMaxTime() { return max; }
        });
    }

    @Test
    void groupsEventsByIpAndRecordsOneAlertPerBurst() {
        when(eventRepository.findDistinctSourceIpsByJobId(1L)).thenReturn(List.of("203.0.113.45", "198.51.100.23"));
        jobHasRange(T0, T0.plusMinutes(5));
        List<IpTime> rows = new ArrayList<>();
        IntStream.range(0, 2).forEach(i -> rows.add(row("198.51.100.23", T0.plusSeconds(i)))); // below threshold
        IntStream.range(0, 6).forEach(i -> rows.add(row("203.0.113.45", T0.plusSeconds(i * 20L))));
        when(eventRepository.findRuleCandidates(eq(EventType.LOGIN_FAILURE), isNull(), anyList(), any(), any()))
                .thenReturn(rows);

        int alerts = detectionService.runForJob(1L);

        assertThat(alerts).isEqualTo(1);
        verify(alertService).recordDetection(
                new Detection("SSH_BRUTE_FORCE", "203.0.113.45", T0, T0.plusSeconds(100), 6),
                bruteForce.description(), Duration.ofMinutes(10));
        // Query range = job range widened by the rule window on both sides.
        verify(eventRepository).findRuleCandidates(EventType.LOGIN_FAILURE, null,
                List.of("203.0.113.45", "198.51.100.23"), T0.minusMinutes(10), T0.plusMinutes(15));
    }

    @Test
    void disabledRuleIsNotQueried() {
        when(eventRepository.findDistinctSourceIpsByJobId(1L)).thenReturn(List.of("203.0.113.77"));
        jobHasRange(T0, T0);
        when(eventRepository.findRuleCandidates(any(), any(), anyList(), any(), any())).thenReturn(List.of());

        detectionService.runForJob(1L);

        verify(eventRepository, never()).findRuleCandidates(eq(EventType.HTTP_REQUEST), eq(404), anyList(), any(), any());
    }

    @Test
    void jobWithoutIpsDoesNothing() {
        when(eventRepository.findDistinctSourceIpsByJobId(1L)).thenReturn(List.of());
        jobHasRange(null, null);

        assertThat(detectionService.runForJob(1L)).isZero();
        verify(eventRepository, never()).findRuleCandidates(any(), any(), anyList(), any(), any());
    }
}
