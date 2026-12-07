package com.logsift.dto;

import com.logsift.domain.AlertStatus;
import jakarta.validation.constraints.NotNull;

/** Body of PATCH /api/alerts/{id}/status, e.g. {"status": "ACKNOWLEDGED"}. */
public record AlertStatusUpdateRequest(@NotNull AlertStatus status) {
}
