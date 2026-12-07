package com.logsift.service;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class EventSpecificationsTest {

    @Test
    void likeWildcardsInKeywordAreEscaped() {
        // input: 100%_done\   expected: 100\%\_done\\
        assertThat(EventSpecifications.escapeLike("100%_done\\")).isEqualTo("100\\%\\_done\\\\");
    }

    @Test
    void plainKeywordIsUnchanged() {
        assertThat(EventSpecifications.escapeLike("Failed password")).isEqualTo("Failed password");
    }
}
