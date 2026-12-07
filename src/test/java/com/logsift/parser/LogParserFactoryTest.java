package com.logsift.parser;

import com.logsift.domain.SourceType;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class LogParserFactoryTest {

    private final AuthLogParser auth = new AuthLogParser(Clock.systemUTC());
    private final AccessLogParser access = new AccessLogParser();

    @Test
    void returnsTheParserForEachSourceType() {
        LogParserFactory factory = new LogParserFactory(List.of(auth, access));

        assertThat(factory.getParser(SourceType.AUTH_LOG)).isSameAs(auth);
        assertThat(factory.getParser(SourceType.ACCESS_LOG)).isSameAs(access);
    }

    @Test
    void everySourceTypeHasAParser() {
        LogParserFactory factory = new LogParserFactory(List.of(auth, access));

        for (SourceType type : SourceType.values()) {
            assertThat(factory.getParser(type).sourceType()).isEqualTo(type);
        }
    }

    @Test
    void missingParserFailsClearly() {
        LogParserFactory factory = new LogParserFactory(List.of(auth));

        assertThatThrownBy(() -> factory.getParser(SourceType.ACCESS_LOG))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("ACCESS_LOG");
    }

    @Test
    void duplicateParsersAreRejectedAtStartup() {
        assertThatThrownBy(() -> new LogParserFactory(List.of(access, new AccessLogParser())))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Two parsers");
    }
}
