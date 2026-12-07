package com.logsift.rule;

import com.logsift.config.RuleProperties.RuleConfig;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * Base class for "at least N events from the same IP within window W" rules.
 * Subclasses only say which events to count (Template Method pattern: the algorithm is
 * fixed here, the variable parts are abstract methods).
 *
 * <p>Algorithm (two pointers over sorted timestamps, O(n) after sorting):
 * for every event {@code end}, move {@code start} forward until times[end] - times[start] <= W.
 * The window [start..end] then holds every event within W before times[end]. If it holds
 * at least N events, the rule fires. Windows that share events are merged into one
 * detection, so one long attack produces one alert instead of one per event.
 * "Within W" is inclusive: N events spanning exactly W still fire.
 */
public abstract class SlidingWindowRule implements DetectionRule {

    private final RuleConfig config;

    protected SlidingWindowRule(RuleConfig config) {
        this.config = config;
    }

    @Override
    public boolean enabled() {
        return config.enabled();
    }

    @Override
    public Duration window() {
        return config.window();
    }

    public int threshold() {
        return config.threshold();
    }

    /** "10 minutes", "1 minute", "90 seconds" - for alert descriptions. */
    protected String windowText() {
        Duration w = window();
        if (w.toSecondsPart() == 0 && w.toMinutes() > 0) {
            return w.toMinutes() + (w.toMinutes() == 1 ? " minute" : " minutes");
        }
        return w.toSeconds() + (w.toSeconds() == 1 ? " second" : " seconds");
    }

    @Override
    public List<Detection> evaluate(String sourceIp, List<LocalDateTime> unsortedTimes) {
        List<LocalDateTime> times = unsortedTimes.stream().sorted().toList();
        List<Detection> detections = new ArrayList<>();

        int start = 0;
        int burstFirst = -1; // index range of the current merged burst, -1 = none
        int burstLast = -1;

        for (int end = 0; end < times.size(); end++) {
            while (Duration.between(times.get(start), times.get(end)).compareTo(window()) > 0) {
                start++;
            }
            if (end - start + 1 >= threshold()) {
                if (burstFirst != -1 && start <= burstLast) {
                    burstLast = end;                 // overlaps the current burst: extend it
                } else {
                    if (burstFirst != -1) {          // a separate burst: close the previous one
                        detections.add(toDetection(sourceIp, times, burstFirst, burstLast));
                    }
                    burstFirst = start;
                    burstLast = end;
                }
            }
        }
        if (burstFirst != -1) {
            detections.add(toDetection(sourceIp, times, burstFirst, burstLast));
        }
        return detections;
    }

    private Detection toDetection(String ip, List<LocalDateTime> times, int first, int last) {
        return new Detection(name(), ip, times.get(first), times.get(last), last - first + 1);
    }
}
