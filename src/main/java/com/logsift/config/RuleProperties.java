package com.logsift.config;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

/**
 * Type-safe binding of the "logsift.rules" section of application.yml.
 * Thresholds can be changed in configuration (or with environment variables such as
 * LOGSIFT_RULES_BRUTEFORCE_THRESHOLD=10) without touching code.
 * @Validated: the application refuses to start if the configuration is invalid
 * (e.g. threshold 0), instead of failing later at runtime.
 */
@Validated
@ConfigurationProperties(prefix = "logsift.rules")
public record RuleProperties(
        @Valid @NotNull RuleConfig bruteForce,
        @Valid @NotNull RuleConfig webScan) {

    /**
     * @param threshold minimum number of matching events ...
     * @param window    ... that must occur within this duration (e.g. 10m, 5m, 30s)
     */
    public record RuleConfig(
            boolean enabled,
            @Min(2) int threshold,
            @NotNull Duration window) {
    }
}
