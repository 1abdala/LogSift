package com.logsift.parser;

import com.logsift.domain.EventType;
import com.logsift.domain.Severity;
import com.logsift.domain.SourceType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.LocalDateTime;

import static org.assertj.core.api.Assertions.assertThat;

class AccessLogParserTest {

    private final AccessLogParser parser = new AccessLogParser();

    private ParsedEvent parseOk(String line) {
        ParseResult result = parser.parse(line);
        assertThat(result).isInstanceOf(ParseResult.Success.class);
        return ((ParseResult.Success) result).event();
    }

    private String parseFailure(String line) {
        ParseResult result = parser.parse(line);
        assertThat(result).isInstanceOf(ParseResult.Failure.class);
        return ((ParseResult.Failure) result).reason();
    }

    @Test
    void combinedFormatLine() {
        ParsedEvent e = parseOk("203.0.113.77 - - [05/Mar/2026:14:20:00 +0000] \"GET /wp-login.php HTTP/1.1\" 404 196 \"-\" \"Mozilla/5.0 (compatible; ExampleScanner/1.0)\"");

        assertThat(e.eventTime()).isEqualTo(LocalDateTime.of(2026, 3, 5, 14, 20, 0));
        assertThat(e.sourceType()).isEqualTo(SourceType.ACCESS_LOG);
        assertThat(e.eventType()).isEqualTo(EventType.HTTP_REQUEST);
        assertThat(e.sourceIp()).isEqualTo("203.0.113.77");
        assertThat(e.httpStatus()).isEqualTo(404);
        assertThat(e.severity()).isEqualTo(Severity.WARNING);
        assertThat(e.username()).isNull();
        assertThat(e.host()).isNull();
        assertThat(e.message()).isEqualTo("GET /wp-login.php HTTP/1.1 -> 404");
    }

    @Test
    void commonFormatWithoutRefererAndAgent() {
        ParsedEvent e = parseOk("192.0.2.10 - - [05/Mar/2026:09:00:00 +0000] \"GET / HTTP/1.1\" 200 512");

        assertThat(e.httpStatus()).isEqualTo(200);
    }

    @Test
    void timestampWithOffsetIsConvertedToUtc() {
        ParsedEvent e = parseOk("192.0.2.10 - - [05/Mar/2026:16:00:00 +0200] \"GET / HTTP/1.1\" 200 512 \"-\" \"curl/8.0\"");

        assertThat(e.eventTime()).isEqualTo(LocalDateTime.of(2026, 3, 5, 14, 0, 0));
    }

    @Test
    void authenticatedUserIsCaptured() {
        ParsedEvent e = parseOk("192.0.2.25 - bob [05/Mar/2026:09:00:00 +0000] \"GET /private HTTP/1.1\" 200 10 \"-\" \"curl/8.0\"");

        assertThat(e.username()).isEqualTo("bob");
    }

    @Test
    void bytesCanBeDash() {
        ParsedEvent e = parseOk("192.0.2.10 - - [05/Mar/2026:09:00:00 +0000] \"HEAD / HTTP/1.1\" 304 - \"-\" \"curl/8.0\"");

        assertThat(e.httpStatus()).isEqualTo(304);
        assertThat(e.severity()).isEqualTo(Severity.INFO);
    }

    @Test
    void escapedQuotesInsideRequestAndUserAgent() {
        // Regression test: see DEBUGGING.md, bug #1 (quoted strings with \" inside).
        ParsedEvent e = parseOk("198.51.100.50 - - [05/Mar/2026:14:25:00 +0000] \"GET /search?q=\\\"x\\\" HTTP/1.1\" 400 0 \"-\" \"sqlmap \\\"test\\\"\"");

        assertThat(e.message()).isEqualTo("GET /search?q=\\\"x\\\" HTTP/1.1 -> 400");
    }

    @Test
    void emptyRequestFromPortScanner() {
        ParsedEvent e = parseOk("203.0.113.9 - - [05/Mar/2026:14:25:00 +0000] \"\" 400 0 \"-\" \"-\"");

        assertThat(e.message()).isEqualTo("-");
        assertThat(e.httpStatus()).isEqualTo(400);
    }

    @Test
    void ipv6Client() {
        ParsedEvent e = parseOk("2001:db8::7 - - [05/Mar/2026:09:00:00 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" \"curl/8.0\"");

        assertThat(e.sourceIp()).isEqualTo("2001:db8::7");
    }

    @ParameterizedTest
    @CsvSource({"200, INFO", "301, INFO", "399, INFO", "400, WARNING", "404, WARNING", "499, WARNING", "500, ERROR", "503, ERROR"})
    void severityBoundaries(int status, Severity expected) {
        assertThat(AccessLogParser.severityFor(status)).isEqualTo(expected);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "GET /index.html HTTP/1.1",                                                                  // not a log line
            "203.0.113.5 - - [05/Mar/2026:14:30:00 +0000] \"GET / HTTP/1.1\" abc 12 \"-\" \"curl/8.0\"", // status not numeric
            "203.0.113.5 - - [05/Mar/2026:14:30:00 +0000] \"GET / HTTP/1.1\" 2000 12",                  // 4-digit status
            "203.0.113.5 - - 05/Mar/2026:14:30:00 +0000 \"GET / HTTP/1.1\" 200 12",                     // no brackets
            "203.0.113.5 - - [05/Mar/2026:14:30:00 +0000] \"GET / HTTP/1.1 200 12",                     // unterminated quote
            "not-an-ip - - [05/Mar/2026:14:30:00 +0000] \"GET / HTTP/1.1\" 200 12"                       // bad client address
    })
    void malformedLinesAreFailures(String line) {
        assertThat(parseFailure(line)).isEqualTo("not a combined/common access log line");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "203.0.113.5 - - [32/Mar/2026:14:30:00 +0000] \"GET / HTTP/1.1\" 200 12", // day 32
            "203.0.113.5 - - [05/Foo/2026:14:30:00 +0000] \"GET / HTTP/1.1\" 200 12", // bad month
            "203.0.113.5 - - [05/Mar/2026:14:30:00] \"GET / HTTP/1.1\" 200 12"        // missing offset
    })
    void invalidTimestamps(String line) {
        assertThat(parseFailure(line)).isEqualTo("invalid timestamp");
    }

    @ParameterizedTest
    @ValueSource(strings = {"099", "600", "999"})
    void statusOutsideHttpRange(String status) {
        assertThat(parseFailure("203.0.113.5 - - [05/Mar/2026:14:30:00 +0000] \"GET / HTTP/1.1\" " + status + " 12"))
                .startsWith("invalid HTTP status");
    }
}
