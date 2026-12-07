package com.logsift.service;

import com.logsift.domain.Alert;
import com.logsift.domain.AlertStatus;
import com.logsift.exception.NotFoundException;
import com.logsift.repository.AlertRepository;
import com.logsift.rule.Detection;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AlertServiceTest {

    private static final LocalDateTime T0 = LocalDateTime.of(2026, 3, 5, 14, 0);
    private static final Duration WINDOW = Duration.ofMinutes(10);
    private static final Detection DETECTION = new Detection("SSH_BRUTE_FORCE", "203.0.113.45", T0, T0.plusMinutes(3), 8);

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-03-06T00:00:00Z"), ZoneOffset.UTC);

    @Mock
    private AlertRepository alertRepository;

    private AlertService alertService;

    @BeforeEach
    void setUp() {
        alertService = new AlertService(alertRepository, CLOCK);
    }

    @Test
    void newDetectionCreatesAnOpenAlert() {
        when(alertRepository.findOverlapping(any(), any(), any(), any(), any())).thenReturn(List.of());
        when(alertRepository.save(any(Alert.class))).thenAnswer(inv -> inv.getArgument(0));

        Alert alert = alertService.recordDetection(DETECTION, "desc", WINDOW);

        assertThat(alert.getStatus()).isEqualTo(AlertStatus.OPEN);
        assertThat(alert.getEventCount()).isEqualTo(8);
        assertThat(alert.getCreatedAt()).isEqualTo(LocalDateTime.of(2026, 3, 6, 0, 0));
        // The search range is widened by one window on both sides.
        verify(alertRepository).findOverlapping("SSH_BRUTE_FORCE", "203.0.113.45", AlertStatus.active(),
                T0.minus(WINDOW), T0.plusMinutes(3).plus(WINDOW));
    }

    @Test
    void overlappingDetectionUpdatesTheExistingAlertInsteadOfCreatingADuplicate() {
        Alert existing = Alert.open("SSH_BRUTE_FORCE", "203.0.113.45", "desc", T0, T0.plusMinutes(2), 5, T0);
        when(alertRepository.findOverlapping(any(), any(), any(), any(), any())).thenReturn(List.of(existing));

        Alert result = alertService.recordDetection(DETECTION, "desc", WINDOW);

        assertThat(result).isSameAs(existing);
        assertThat(existing.getEventCount()).isEqualTo(8);
        assertThat(existing.getLastSeen()).isEqualTo(T0.plusMinutes(3));
        verify(alertRepository, never()).save(any());
    }

    @Test
    void changeStatusOfUnknownAlertIsNotFound() {
        when(alertRepository.findById(99L)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> alertService.changeStatus(99L, AlertStatus.RESOLVED))
                .isInstanceOf(NotFoundException.class)
                .hasMessage("Alert 99 not found");
    }
}
