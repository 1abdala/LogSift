package com.logsift.service;

import com.logsift.domain.Alert;
import com.logsift.domain.AlertStatus;
import com.logsift.dto.AlertResponse;
import com.logsift.dto.PageResponse;
import com.logsift.exception.NotFoundException;
import com.logsift.repository.AlertRepository;
import com.logsift.rule.Detection;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;

@Service
public class AlertService {

    private final AlertRepository alertRepository;
    private final Clock clock;

    public AlertService(AlertRepository alertRepository, Clock clock) {
        this.alertRepository = alertRepository;
        this.clock = clock;
    }

    /**
     * Store a detection, avoiding duplicate alerts: if an OPEN or ACKNOWLEDGED alert for the
     * same rule and IP overlaps the detection (or is within one window of it), widen that
     * alert instead of creating a new one. A RESOLVED alert is never reused: a new attack
     * after resolution opens a new alert.
     *
     * <p>Propagation REQUIRED (the default): when called from DetectionService.runForJob,
     * this joins the caller's transaction instead of starting its own.
     */
    @Transactional
    public Alert recordDetection(Detection detection, String description, Duration window) {
        LocalDateTime now = LocalDateTime.now(clock);
        List<Alert> overlapping = alertRepository.findOverlapping(
                detection.ruleName(), detection.sourceIp(), AlertStatus.active(),
                detection.firstSeen().minus(window), detection.lastSeen().plus(window));

        if (!overlapping.isEmpty()) {
            Alert existing = overlapping.get(0);
            // No save() needed: 'existing' is a managed entity, Hibernate flushes the change at commit.
            existing.merge(detection.firstSeen(), detection.lastSeen(), detection.eventCount(), now);
            return existing;
        }
        return alertRepository.save(Alert.open(detection.ruleName(), detection.sourceIp(), description,
                detection.firstSeen(), detection.lastSeen(), detection.eventCount(), now));
    }

    @Transactional(readOnly = true)
    public PageResponse<AlertResponse> list(AlertStatus status, int page, int size) {
        PageRequest request = PageRequest.of(page, size, Sort.by(Sort.Direction.DESC, "lastSeen", "id"));
        Page<Alert> alerts = status == null
                ? alertRepository.findAll(request)
                : alertRepository.findByStatus(status, request);
        return PageResponse.from(alerts.map(AlertResponse::from));
    }

    @Transactional(readOnly = true)
    public long countOpen() {
        return alertRepository.countByStatus(AlertStatus.OPEN);
    }

    @Transactional(readOnly = true)
    public AlertResponse get(long id) {
        return AlertResponse.from(find(id));
    }

    /** @throws com.logsift.exception.InvalidStatusTransitionException for a forbidden transition (409) */
    @Transactional
    public AlertResponse changeStatus(long id, AlertStatus target) {
        Alert alert = find(id);
        alert.changeStatus(target, LocalDateTime.now(clock));
        return AlertResponse.from(alert);
    }

    private Alert find(long id) {
        return alertRepository.findById(id).orElseThrow(() -> new NotFoundException("Alert " + id + " not found"));
    }
}
