package com.logsift.dto;

import com.logsift.domain.Alert;
import com.logsift.domain.AlertStatus;

import java.time.LocalDateTime;

public record AlertResponse(
        long id,
        String ruleName,
        String sourceIp,
        String description,
        LocalDateTime firstSeen,
        LocalDateTime lastSeen,
        int eventCount,
        AlertStatus status,
        LocalDateTime createdAt,
        LocalDateTime updatedAt) {

    public static AlertResponse from(Alert a) {
        return new AlertResponse(a.getId(), a.getRuleName(), a.getSourceIp(), a.getDescription(),
                a.getFirstSeen(), a.getLastSeen(), a.getEventCount(), a.getStatus(),
                a.getCreatedAt(), a.getUpdatedAt());
    }
}
