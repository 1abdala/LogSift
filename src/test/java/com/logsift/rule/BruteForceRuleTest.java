package com.logsift.rule;

import com.logsift.config.RuleProperties;
import com.logsift.config.RuleProperties.RuleConfig;
import com.logsift.domain.EventType;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;

/** Default configuration: 5 failed logins within 10 minutes. */
class BruteForceRuleTest {

    private static final String IP = "203.0.113.45";
    private static final LocalDateTime T0 = LocalDateTime.of(2026, 3, 5, 14, 0, 0);

    private final BruteForceRule rule = new BruteForceRule(new RuleProperties(
            new RuleConfig(true, 5, Duration.ofMinutes(10)),
            new RuleConfig(true, 20, Duration.ofMinutes(5))));

    /** n timestamps starting at T0, 'step' apart. */
    private static List<LocalDateTime> times(int n, Duration step) {
        return IntStream.range(0, n).mapToObj(i -> T0.plus(step.multipliedBy(i))).toList();
    }

    @Test
    void selectsFailedLogins() {
        assertThat(rule.name()).isEqualTo("SSH_BRUTE_FORCE");
        assertThat(rule.selector()).isEqualTo(new EventSelector(EventType.LOGIN_FAILURE, null));
        assertThat(rule.description()).isEqualTo("5 or more failed SSH logins from the same IP within 10 minutes");
    }

    @Test
    void fourFailuresIsBelowThreshold() {
        assertThat(rule.evaluate(IP, times(4, Duration.ofSeconds(10)))).isEmpty();
    }

    @Test
    void exactlyFiveFailuresFires() {
        List<Detection> detections = rule.evaluate(IP, times(5, Duration.ofSeconds(10)));

        assertThat(detections).containsExactly(
                new Detection("SSH_BRUTE_FORCE", IP, T0, T0.plusSeconds(40), 5));
    }

    @Test
    void fiveFailuresSpanningExactlyTenMinutesFires() {
        // 0, 2.5, 5, 7.5, 10 minutes: first-to-last is exactly the window -> inclusive boundary fires
        List<Detection> detections = rule.evaluate(IP, times(5, Duration.ofSeconds(150)));

        assertThat(detections).hasSize(1);
        assertThat(detections.get(0).lastSeen()).isEqualTo(T0.plusMinutes(10));
    }

    @Test
    void fiveFailuresSpanningTenMinutesAndOneSecondDoesNotFire() {
        List<LocalDateTime> t = new ArrayList<>(times(4, Duration.ofSeconds(150)));
        t.add(T0.plusMinutes(10).plusSeconds(1));

        assertThat(rule.evaluate(IP, t)).isEmpty();
    }

    @Test
    void slowAttackIsNotDetected() {
        // 6 failures, 4 minutes apart: any 10-minute window holds at most 3.
        assertThat(rule.evaluate(IP, times(6, Duration.ofMinutes(4)))).isEmpty();
    }

    @Test
    void longContinuousAttackIsOneDetectionWithAllEvents() {
        // 30 failures, one per minute: every window qualifies and they overlap -> one merged incident.
        List<Detection> detections = rule.evaluate(IP, times(30, Duration.ofMinutes(1)));

        assertThat(detections).containsExactly(
                new Detection("SSH_BRUTE_FORCE", IP, T0, T0.plusMinutes(29), 30));
    }

    @Test
    void twoSeparateBurstsAreTwoDetections() {
        List<LocalDateTime> t = new ArrayList<>(times(5, Duration.ofSeconds(10)));
        LocalDateTime later = T0.plusHours(2);
        IntStream.range(0, 6).forEach(i -> t.add(later.plusSeconds(i * 10L)));

        List<Detection> detections = rule.evaluate(IP, t);

        assertThat(detections).hasSize(2);
        assertThat(detections.get(0).eventCount()).isEqualTo(5);
        assertThat(detections.get(1).firstSeen()).isEqualTo(later);
        assertThat(detections.get(1).eventCount()).isEqualTo(6);
    }

    @Test
    void earlyStragglerIsNotPartOfTheBurst() {
        // One failure an hour before a 5-event burst must not be counted in it.
        List<LocalDateTime> t = new ArrayList<>(times(5, Duration.ofSeconds(10)));
        t.add(T0.minusHours(1));

        Detection d = rule.evaluate(IP, t).get(0);

        assertThat(d.firstSeen()).isEqualTo(T0);
        assertThat(d.eventCount()).isEqualTo(5);
    }

    @Test
    void inputOrderDoesNotMatter() {
        List<LocalDateTime> t = new ArrayList<>(times(5, Duration.ofSeconds(10)));
        Collections.reverse(t);

        assertThat(rule.evaluate(IP, t)).hasSize(1);
    }

    @Test
    void identicalTimestampsCountSeparately() {
        List<LocalDateTime> t = Collections.nCopies(5, T0);

        assertThat(rule.evaluate(IP, t)).containsExactly(new Detection("SSH_BRUTE_FORCE", IP, T0, T0, 5));
    }

    @Test
    void noEventsNoDetections() {
        assertThat(rule.evaluate(IP, List.of())).isEmpty();
    }

    @Test
    void thresholdComesFromConfiguration() {
        BruteForceRule strict = new BruteForceRule(new RuleProperties(
                new RuleConfig(true, 3, Duration.ofMinutes(1)),
                new RuleConfig(true, 20, Duration.ofMinutes(5))));

        assertThat(strict.evaluate(IP, times(3, Duration.ofSeconds(30)))).hasSize(1);
        assertThat(strict.evaluate(IP, times(3, Duration.ofSeconds(31)))).isEmpty(); // spans 62 s > 1 min
        assertThat(strict.description()).isEqualTo("3 or more failed SSH logins from the same IP within 1 minute");
    }
}
