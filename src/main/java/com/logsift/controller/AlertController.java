package com.logsift.controller;

import com.logsift.domain.AlertStatus;
import com.logsift.dto.AlertResponse;
import com.logsift.dto.AlertStatusUpdateRequest;
import com.logsift.dto.PageResponse;
import com.logsift.service.AlertService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@Tag(name = "Alerts", description = "Alerts raised by detection rules")
public class AlertController {

    private final AlertService alertService;

    public AlertController(AlertService alertService) {
        this.alertService = alertService;
    }

    @Operation(summary = "List alerts, most recent activity first; optionally filter by status")
    @GetMapping("/api/alerts")
    public PageResponse<AlertResponse> list(@RequestParam(required = false) AlertStatus status,
                                            @RequestParam(defaultValue = "0") @Min(0) int page,
                                            @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size) {
        return alertService.list(status, page, size);
    }

    @Operation(summary = "Get one alert")
    @GetMapping("/api/alerts/{id}")
    public AlertResponse get(@PathVariable long id) {
        return alertService.get(id);
    }

    /**
     * PATCH because only one field of the alert changes (PUT would replace the whole resource).
     * Returns 409 Conflict for a transition the life cycle forbids, e.g. RESOLVED -> ACKNOWLEDGED.
     */
    @Operation(summary = "Change alert status (OPEN, ACKNOWLEDGED, RESOLVED)")
    @PatchMapping("/api/alerts/{id}/status")
    public AlertResponse changeStatus(@PathVariable long id, @Valid @RequestBody AlertStatusUpdateRequest request) {
        return alertService.changeStatus(id, request.status());
    }
}
