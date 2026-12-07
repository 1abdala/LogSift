package com.logsift.dto;

import com.logsift.service.IngestionResult;

/** Response of POST /api/uploads. */
public record UploadResponse(IngestionJobResponse job, int alertsTriggered) {

    public static UploadResponse from(IngestionResult result) {
        return new UploadResponse(IngestionJobResponse.from(result.job()), result.alertsTriggered());
    }
}
