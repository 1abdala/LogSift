package com.logsift.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;

/**
 * "Now" is injected as a Clock bean instead of calling LocalDateTime.now() everywhere.
 * Production uses the real UTC clock; tests pass a Clock.fixed(...) so time-dependent
 * logic (e.g. guessing the year of a syslog line) is deterministic.
 */
@Configuration
public class ClockConfig {

    @Bean
    public Clock clock() {
        return Clock.systemUTC();
    }
}
