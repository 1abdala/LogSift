package com.logsift.parser;

import com.logsift.domain.EventType;
import com.logsift.domain.Severity;
import com.logsift.domain.SourceType;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.format.ResolverStyle;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses classic syslog lines from /var/log/auth.log, e.g.
 * <pre>
 * Mar  5 14:02:11 web01 sshd[3101]: Failed password for invalid user admin from 203.0.113.45 port 40001 ssh2
 * </pre>
 * Layout: {@code <Mon> <day> <HH:mm:ss> <host> <process>[<pid>]: <message>}.
 */
@Component
public class AuthLogParser implements LogParser {

    /**
     * Syslog header. Named groups make the code readable: matcher.group("host").
     * The day is space-padded ("Mar  5"), hence {@code \s+}. The [pid] part is optional.
     */
    private static final Pattern HEADER = Pattern.compile(
            "^(?<month>[A-Za-z]{3})\\s+(?<day>\\d{1,2})\\s+(?<time>\\d{2}:\\d{2}:\\d{2})\\s+"
                    + "(?<host>\\S+)\\s+(?<process>[^\\s\\[:]+)(?:\\[(?<pid>\\d+)])?:\\s*(?<msg>.*)$");

    /** IPv4 or IPv6 address characters. */
    private static final String IP = "(?<ip>[0-9A-Fa-f:.]+)";

    private static final Pattern FAILED = Pattern.compile(
            "^Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(?<user>\\S+) from "
                    + IP + " port \\d+");

    private static final Pattern ACCEPTED = Pattern.compile(
            "^Accepted (?:password|publickey|keyboard-interactive/pam) for (?<user>\\S+) from " + IP + " port \\d+");

    /** "Invalid user X from IP" is always followed by a "Failed password" line, which is the one we count. */
    private static final Pattern INVALID_USER = Pattern.compile("^Invalid user (?<user>\\S*) from " + IP);

    /**
     * STRICT resolving rejects impossible dates such as Feb 30 instead of silently
     * adjusting them. With STRICT, the year must be 'uuuu' (not 'yyyy', which is year-of-era).
     * Locale.ENGLISH because month names in logs are English regardless of the server locale.
     */
    private static final DateTimeFormatter TIMESTAMP = DateTimeFormatter
            .ofPattern("MMM d HH:mm:ss uuuu", Locale.ENGLISH)
            .withResolverStyle(ResolverStyle.STRICT);

    private final Clock clock;

    public AuthLogParser(Clock clock) {
        this.clock = clock;
    }

    @Override
    public SourceType sourceType() {
        return SourceType.AUTH_LOG;
    }

    @Override
    public ParseResult parse(String line) {
        if (line == null || line.isBlank()) {
            return ParseResult.failure("empty line");
        }
        Matcher header = HEADER.matcher(line);
        if (!header.matches()) {
            return ParseResult.failure("not a syslog line");
        }

        LocalDateTime eventTime;
        try {
            eventTime = resolveTimestamp(header.group("month"), header.group("day"), header.group("time"));
        } catch (DateTimeParseException e) {
            return ParseResult.failure("invalid timestamp");
        }

        String host = header.group("host");
        String process = header.group("process");
        String message = header.group("msg").trim();

        Matcher m;
        if ((m = FAILED.matcher(message)).find()) {
            return event(line, eventTime, host, Severity.WARNING, EventType.LOGIN_FAILURE,
                    m.group("ip"), m.group("user"), message);
        }
        if ((m = ACCEPTED.matcher(message)).find()) {
            return event(line, eventTime, host, Severity.INFO, EventType.LOGIN_SUCCESS,
                    m.group("ip"), m.group("user"), message);
        }
        if ((m = INVALID_USER.matcher(message)).find()) {
            return event(line, eventTime, host, Severity.WARNING, EventType.OTHER,
                    m.group("ip"), emptyToNull(m.group("user")), message);
        }
        // Any other well-formed syslog line (sudo, cron, session opened...) is kept as OTHER.
        return event(line, eventTime, host, Severity.INFO, EventType.OTHER, null, null,
                process + ": " + message);
    }

    /**
     * Syslog timestamps have no year. Assume the current year; if that puts the event
     * more than one day in the future, it must be from last year (e.g. a "Dec 31" line
     * read on Jan 1). One day of tolerance absorbs clock and time-zone skew.
     * Last year is also tried when the date does not exist this year ("Feb 29" read in a
     * non-leap year must come from the previous, leap, year).
     */
    private LocalDateTime resolveTimestamp(String month, String day, String time) {
        LocalDateTime now = LocalDateTime.now(clock);
        String normalisedMonth = month.substring(0, 1).toUpperCase(Locale.ROOT)
                + month.substring(1).toLowerCase(Locale.ROOT);
        String text = normalisedMonth + " " + day + " " + time + " ";
        try {
            LocalDateTime candidate = LocalDateTime.parse(text + now.getYear(), TIMESTAMP);
            if (!candidate.isAfter(now.plusDays(1))) {
                return candidate;
            }
        } catch (DateTimeParseException invalidThisYear) {
            // fall through and try last year
        }
        return LocalDateTime.parse(text + (now.getYear() - 1), TIMESTAMP); // may throw: caller handles
    }

    private ParseResult event(String raw, LocalDateTime time, String host, Severity severity,
                              EventType type, String ip, String user, String message) {
        return ParseResult.success(new ParsedEvent(time, host, SourceType.AUTH_LOG, severity, type,
                ip, user, null, message, raw));
    }

    private static String emptyToNull(String s) {
        return s == null || s.isEmpty() ? null : s;
    }
}
