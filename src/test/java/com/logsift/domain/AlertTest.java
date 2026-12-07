package com.logsift.domain;

import com.logsift.exception.InvalidStatusTransitionException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.time.LocalDateTime;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AlertTest {

    private static final LocalDateTime T0 = LocalDateTime.of(2026, 3, 5, 14, 0);

    private static Alert newAlert() {
        return Alert.open("SSH_BRUTE_FORCE", "203.0.113.45", "desc", T0, T0.plusMinutes(3), 8, T0.plusHours(1));
    }

    @ParameterizedTest(name = "{0} -> {1} allowed={2}")
    @CsvSource({
            "OPEN, ACKNOWLEDGED, true",
            "OPEN, RESOLVED, true",
            "OPEN, OPEN, true",
            "ACKNOWLEDGED, RESOLVED, true",
            "ACKNOWLEDGED, OPEN, true",
            "RESOLVED, OPEN, true",
            "RESOLVED, ACKNOWLEDGED, false"
    })
    void statusTransitions(AlertStatus from, AlertStatus to, boolean allowed) {
        assertThat(from.canTransitionTo(to)).isEqualTo(allowed);
    }

    @Test
    void newAlertIsOpen() {
        assertThat(newAlert().getStatus()).isEqualTo(AlertStatus.OPEN);
    }

    @Test
    void forbiddenTransitionThrows() {
        Alert alert = newAlert();
        alert.changeStatus(AlertStatus.RESOLVED, T0.plusHours(2));

        assertThatThrownBy(() -> alert.changeStatus(AlertStatus.ACKNOWLEDGED, T0.plusHours(3)))
                .isInstanceOf(InvalidStatusTransitionException.class)
                .hasMessage("Cannot change alert status from RESOLVED to ACKNOWLEDGED");
        assertThat(alert.getStatus()).isEqualTo(AlertStatus.RESOLVED);
    }

    @Test
    void mergeWidensTimeRangeAndKeepsLargerCount() {
        Alert alert = newAlert();

        alert.merge(T0.minusMinutes(1), T0.plusMinutes(10), 12, T0.plusHours(5));

        assertThat(alert.getFirstSeen()).isEqualTo(T0.minusMinutes(1));
        assertThat(alert.getLastSeen()).isEqualTo(T0.plusMinutes(10));
        assertThat(alert.getEventCount()).isEqualTo(12);
        assertThat(alert.getUpdatedAt()).isEqualTo(T0.plusHours(5));
    }

    @Test
    void mergeWithSmallerDetectionKeepsExistingValues() {
        Alert alert = newAlert();

        alert.merge(T0.plusMinutes(1), T0.plusMinutes(2), 5, T0.plusHours(5));

        assertThat(alert.getFirstSeen()).isEqualTo(T0);
        assertThat(alert.getLastSeen()).isEqualTo(T0.plusMinutes(3));
        assertThat(alert.getEventCount()).isEqualTo(8);
    }
}
