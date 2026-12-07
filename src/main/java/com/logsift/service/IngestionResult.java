package com.logsift.service;

import com.logsift.domain.IngestionJob;

/** What an upload produced: the finished job and how many alerts were created or updated. */
public record IngestionResult(IngestionJob job, int alertsTriggered) {
}
