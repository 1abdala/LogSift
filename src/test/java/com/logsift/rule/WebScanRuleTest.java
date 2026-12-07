package com.logsift.rule;

import com.logsift.config.RuleProperties;
import com.logsift.config.RuleProperties.RuleConfig;
import com.logsift.domain.EventType;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;

/** Default configuration: 20 HTTP 404 responses within 5 minutes. */
class WebScanRuleTest {

    private static final String IP = "203.0.113.77";
    private static final LocalDateTime T0 = LocalDateTime.of(2026, 3, 5, 14, 20, 0);

    private final WebScanRule rule = new WebScanRule(new RuleProperties(
            new RuleConfig(true, 5, Duration.ofMinutes(10)),
            new RuleConfig(true, 20, Duration.ofMinutes(5))));

    private static List<LocalDateTime> times(int n, Duration step) {
        return IntStream.range(0, n).mapToObj(i -> T0.plus(step.multipliedBy(i))).toList();
    }

    @Test
    void selectsHttp404Responses() {
        assertThat(rule.name()).isEqualTo("WEB_SCAN");
        assertThat(rule.selector()).isEqualTo(new EventSelector(EventType.HTTP_REQUEST, 404));
        assertThat(rule.window()).isEqualTo(Duration.ofMinutes(5));
    }

    @Test
    void nineteen404sIsBelowThreshold() {
        assertThat(rule.evaluate(IP, times(19, Duration.ofSeconds(3)))).isEmpty();
    }

    @Test
    void exactlyTwenty404sFires() {
        List<Detection> detections = rule.evaluate(IP, times(20, Duration.ofSeconds(3)));

        assertThat(detections).containsExactly(new Detection("WEB_SCAN", IP, T0, T0.plusSeconds(57), 20));
    }

    @Test
    void twentySpanningExactlyFiveMinutesFires() {
        // 19 gaps of 300/19 s do not divide evenly, so place the last event exactly at +5:00.
        List<LocalDateTime> t = new ArrayList<>(times(19, Duration.ofSeconds(10)));
        t.add(T0.plusMinutes(5));

        assertThat(rule.evaluate(IP, t)).hasSize(1);
    }

    @Test
    void twentySpanningFiveMinutesAndOneSecondDoesNotFire() {
        List<LocalDateTime> t = new ArrayList<>(times(19, Duration.ofSeconds(10)));
        t.add(T0.plusMinutes(5).plusSeconds(1));

        assertThat(rule.evaluate(IP, t)).isEmpty();
    }

    @Test
    void sampleScannerWith25RequestsIsOneDetection() {
        // Matches samples/access.log: 25 x 404, 3 seconds apart.
        List<Detection> detections = rule.evaluate(IP, times(25, Duration.ofSeconds(3)));

        assertThat(detections).containsExactly(new Detection("WEB_SCAN", IP, T0, T0.plusSeconds(72), 25));
    }
}
