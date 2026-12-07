package com.logsift.parser;

import com.logsift.domain.EventType;
import com.logsift.domain.Severity;
import com.logsift.domain.SourceType;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;

class AuthLogParserTest {

    /** "Now" is fixed at 2026-03-10 12:00 UTC so year inference is deterministic. */
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-03-10T12:00:00Z"), ZoneOffset.UTC);

    private final AuthLogParser parser = new AuthLogParser(CLOCK);

    /** Helper: asserts the line parsed and returns the event. */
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

    @Nested
    class ValidLines {

        @Test
        void failedPasswordForValidUser() {
            ParsedEvent e = parseOk(
                    "Mar  5 14:03:02 web01 sshd[3105]: Failed password for root from 203.0.113.45 port 40003 ssh2");

            assertThat(e.eventTime()).isEqualTo(LocalDateTime.of(2026, 3, 5, 14, 3, 2));
            assertThat(e.host()).isEqualTo("web01");
            assertThat(e.sourceType()).isEqualTo(SourceType.AUTH_LOG);
            assertThat(e.eventType()).isEqualTo(EventType.LOGIN_FAILURE);
            assertThat(e.severity()).isEqualTo(Severity.WARNING);
            assertThat(e.sourceIp()).isEqualTo("203.0.113.45");
            assertThat(e.username()).isEqualTo("root");
            assertThat(e.httpStatus()).isNull();
            assertThat(e.message()).startsWith("Failed password for root");
            assertThat(e.rawLine()).contains("sshd[3105]");
        }

        @Test
        void failedPasswordForInvalidUserExtractsTheUserName() {
            ParsedEvent e = parseOk(
                    "Mar  5 14:02:11 web01 sshd[3101]: Failed password for invalid user admin from 203.0.113.45 port 40001 ssh2");

            assertThat(e.eventType()).isEqualTo(EventType.LOGIN_FAILURE);
            assertThat(e.username()).isEqualTo("admin");
        }

        @Test
        void acceptedPublicKeyIsALoginSuccess() {
            ParsedEvent e = parseOk(
                    "Mar  5 08:15:22 web01 sshd[2210]: Accepted publickey for deploy from 192.0.2.10 port 50122 ssh2: ED25519 SHA256:x");

            assertThat(e.eventType()).isEqualTo(EventType.LOGIN_SUCCESS);
            assertThat(e.severity()).isEqualTo(Severity.INFO);
            assertThat(e.username()).isEqualTo("deploy");
            assertThat(e.sourceIp()).isEqualTo("192.0.2.10");
        }

        @Test
        void ipv6SourceAddress() {
            ParsedEvent e = parseOk(
                    "Mar  5 14:03:02 web01 sshd[1]: Failed password for root from 2001:db8::1 port 22 ssh2");

            assertThat(e.sourceIp()).isEqualTo("2001:db8::1");
        }

        @Test
        void invalidUserLineIsWarningButNotCountedAsFailedLogin() {
            ParsedEvent e = parseOk("Mar  5 14:02:11 web01 sshd[3101]: Invalid user admin from 203.0.113.45 port 40001");

            // The matching "Failed password ..." line is the one counted, so this must not be a failure.
            assertThat(e.eventType()).isEqualTo(EventType.OTHER);
            assertThat(e.severity()).isEqualTo(Severity.WARNING);
            assertThat(e.sourceIp()).isEqualTo("203.0.113.45");
        }

        @Test
        void otherSyslogLinesAreKeptAsOtherWithProcessName() {
            ParsedEvent e = parseOk(
                    "Mar  5 10:00:00 web01 sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id");

            assertThat(e.eventType()).isEqualTo(EventType.OTHER);
            assertThat(e.sourceIp()).isNull();
            assertThat(e.message()).startsWith("sudo: alice : TTY=pts/0");
        }

        @Test
        void processNameWithDashAndNoPid() {
            ParsedEvent e = parseOk("Mar  5 18:30:00 web01 systemd-logind: New session 42 of user bob.");

            assertThat(e.message()).isEqualTo("systemd-logind: New session 42 of user bob.");
        }

        @Test
        void twoDigitDayWithSingleSpace() {
            ParsedEvent e = parseOk("Mar 10 11:59:59 web01 sshd[1]: Accepted password for bob from 192.0.2.25 port 1 ssh2");

            assertThat(e.eventTime()).isEqualTo(LocalDateTime.of(2026, 3, 10, 11, 59, 59));
        }
    }

    @Nested
    class YearInference {

        @Test
        void dateLaterThisYearMeansLastYear() {
            // Clock is March 2026; "Dec 31" cannot be in the future, so it is Dec 31, 2025.
            ParsedEvent e = parseOk("Dec 31 23:59:59 web01 sshd[1]: Accepted password for bob from 192.0.2.25 port 1 ssh2");

            assertThat(e.eventTime()).isEqualTo(LocalDateTime.of(2025, 12, 31, 23, 59, 59));
        }

        @Test
        void tomorrowIsToleratedAsClockSkew() {
            ParsedEvent e = parseOk("Mar 11 08:00:00 web01 sshd[1]: Accepted password for bob from 192.0.2.25 port 1 ssh2");

            assertThat(e.eventTime().getYear()).isEqualTo(2026);
        }

        @Test
        void february29InNonLeapYearComesFromThePreviousLeapYear() {
            Clock jan2029 = Clock.fixed(Instant.parse("2029-01-10T00:00:00Z"), ZoneOffset.UTC);
            ParseResult result = new AuthLogParser(jan2029)
                    .parse("Feb 29 10:00:00 web01 sshd[1]: Accepted password for bob from 192.0.2.25 port 1 ssh2");

            assertThat(((ParseResult.Success) result).event().eventTime())
                    .isEqualTo(LocalDateTime.of(2028, 2, 29, 10, 0));
        }
    }

    @Nested
    class MalformedLines {

        @ParameterizedTest
        @ValueSource(strings = {
                "this line is not a syslog line at all",
                "Mar  5 14:0",                                        // truncated
                "2026-03-05 14:02:11 web01 sshd[1]: Failed password", // wrong timestamp layout
                "Mar  5 14:02:11 web01",                              // no process / message
                "Xyz  5 14:02:11 web01 sshd[1]: hello"                // unknown month
        })
        void areReportedAsFailuresNotExceptions(String line) {
            assertThat(parseFailure(line)).isNotBlank();
        }

        @Test
        void impossibleDateIsRejected() {
            assertThat(parseFailure("Feb 30 10:00:00 web01 sshd[999]: Failed password for root from 203.0.113.99 port 1 ssh2"))
                    .isEqualTo("invalid timestamp");
        }

        @Test
        void invalidTimeIsRejected() {
            assertThat(parseFailure("Mar  5 25:61:00 web01 sshd[1]: hello")).isEqualTo("invalid timestamp");
        }

        @ParameterizedTest
        @ValueSource(strings = {"", "   ", "\t"})
        void blankLines(String line) {
            assertThat(parseFailure(line)).isEqualTo("empty line");
        }

        @Test
        void nullLine() {
            assertThat(parseFailure(null)).isEqualTo("empty line");
        }
    }

    @Test
    void veryLongMessageIsTruncatedToColumnSize() {
        String longTail = "x".repeat(5000);
        ParsedEvent e = parseOk("Mar  5 10:00:00 web01 kernel: " + longTail);

        assertThat(e.message()).hasSize(ParsedEvent.MAX_MESSAGE);
        assertThat(e.rawLine()).hasSizeGreaterThan(5000); // the raw line is kept in full
    }
}
