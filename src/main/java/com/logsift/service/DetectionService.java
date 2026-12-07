package com.logsift.service;

import com.logsift.repository.LogEventRepository;
import com.logsift.repository.LogEventRepository.IpTime;
import com.logsift.repository.LogEventRepository.TimeRange;
import com.logsift.rule.Detection;
import com.logsift.rule.DetectionRule;
import com.logsift.rule.EventSelector;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Runs every enabled DetectionRule after an upload.
 *
 * <p>Scope: only the source IPs that appear in the new job, and only the job's time range
 * widened by the rule window on both sides. Widening matters: a burst can start in an
 * earlier upload and continue in this one, and those earlier events are already stored.
 */
@Service
public class DetectionService {

    private static final Logger log = LoggerFactory.getLogger(DetectionService.class);

    /** Keep SQL IN (...) lists to a reasonable size. */
    static final int IP_CHUNK_SIZE = 500;

    private final List<DetectionRule> rules;
    private final LogEventRepository eventRepository;
    private final AlertService alertService;

    /** Spring injects every DetectionRule bean: adding a rule is adding one @Component class. */
    public DetectionService(List<DetectionRule> rules, LogEventRepository eventRepository, AlertService alertService) {
        this.rules = rules;
        this.eventRepository = eventRepository;
        this.alertService = alertService;
    }

    /**
     * One transaction for the whole detection run: either all alerts of this run are
     * stored or none are. Returns the number of alerts created or updated.
     */
    @Transactional
    public int runForJob(long jobId) {
        List<String> ips = eventRepository.findDistinctSourceIpsByJobId(jobId);
        TimeRange range = eventRepository.findTimeRangeByJobId(jobId);
        if (ips.isEmpty() || range == null || range.getMinTime() == null) {
            return 0;
        }

        int alerts = 0;
        for (DetectionRule rule : rules) {
            if (!rule.enabled()) {
                continue;
            }
            LocalDateTime from = range.getMinTime().minus(rule.window());
            LocalDateTime to = range.getMaxTime().plus(rule.window());
            for (List<String> chunk : chunks(ips)) {
                for (Detection detection : evaluate(rule, chunk, from, to)) {
                    alertService.recordDetection(detection, rule.description(), rule.window());
                    alerts++;
                }
            }
        }
        log.info("Detection for job {}: {} alert(s) created or updated", jobId, alerts);
        return alerts;
    }

    private List<Detection> evaluate(DetectionRule rule, List<String> ips, LocalDateTime from, LocalDateTime to) {
        EventSelector selector = rule.selector();
        List<IpTime> rows = eventRepository.findRuleCandidates(
                selector.eventType(), selector.httpStatus(), ips, from, to);

        // Rows are ordered by IP, so a LinkedHashMap groups them in one pass, keeping order.
        Map<String, List<LocalDateTime>> timesByIp = new LinkedHashMap<>();
        for (IpTime row : rows) {
            timesByIp.computeIfAbsent(row.getSourceIp(), ip -> new ArrayList<>()).add(row.getEventTime());
        }

        List<Detection> detections = new ArrayList<>();
        timesByIp.forEach((ip, times) -> detections.addAll(rule.evaluate(ip, times)));
        return detections;
    }

    private static List<List<String>> chunks(List<String> values) {
        List<List<String>> chunks = new ArrayList<>();
        for (int i = 0; i < values.size(); i += IP_CHUNK_SIZE) {
            chunks.add(values.subList(i, Math.min(i + IP_CHUNK_SIZE, values.size())));
        }
        return chunks;
    }
}
