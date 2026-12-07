package com.logsift.controller;

import com.logsift.dto.StatsResponse;
import com.logsift.service.StatsService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.LocalDate;

@RestController
@Tag(name = "Statistics", description = "Aggregated event statistics")
public class StatsController {

    private final StatsService statsService;

    public StatsController(StatsService statsService) {
        this.statsService = statsService;
    }

    @Operation(summary = "Event statistics",
            description = "Counts by severity, top 10 source IPs, failed vs successful logins, and events per hour for one day (UTC).")
    @GetMapping("/api/stats")
    public StatsResponse stats(
            @Parameter(description = "Day for events per hour, yyyy-MM-dd. Default: day of the newest event.")
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate date) {
        return statsService.stats(date);
    }
}
