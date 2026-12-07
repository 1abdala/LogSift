package com.logsift.parser;

import com.logsift.domain.EventType;
import com.logsift.domain.Severity;
import com.logsift.domain.SourceType;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.format.ResolverStyle;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses Apache/Nginx access logs in "combined" format:
 * <pre>
 * 203.0.113.77 - - [05/Mar/2026:14:20:00 +0000] "GET /admin HTTP/1.1" 404 196 "-" "curl/8.0"
 * ip         ident user  [time]                    "request"          status bytes "referer" "user-agent"
 * </pre>
 * The trailing referer and user-agent are optional, so the shorter "common" format also parses.
 */
@Component
public class AccessLogParser implements LogParser {

    /**
     * The request, referer and agent are quoted strings that may contain escaped quotes (\"),
     * so a quoted string is: any char except " or \, or a backslash followed by any char.
     */
    private static final String QUOTED_BODY = "(?:[^\"\\\\]|\\\\.)*";

    private static final Pattern COMBINED = Pattern.compile(
            "^(?<ip>[0-9A-Fa-f:.]+) \\S+ (?<user>\\S+) \\[(?<time>[^\\]]+)] "
                    + "\"(?<request>" + QUOTED_BODY + ")\" "
                    + "(?<status>\\d{3}) (?<bytes>\\d+|-)"
                    + "(?: \"(?<referer>" + QUOTED_BODY + ")\" \"(?<agent>" + QUOTED_BODY + ")\")?"
                    + "\\s*$");

    /** e.g. 05/Mar/2026:14:20:00 +0000. 'Z' accepts offsets like +0000 or -0700. */
    private static final DateTimeFormatter TIMESTAMP = DateTimeFormatter
            .ofPattern("dd/MMM/uuuu:HH:mm:ss Z", Locale.ENGLISH)
            .withResolverStyle(ResolverStyle.STRICT);

    @Override
    public SourceType sourceType() {
        return SourceType.ACCESS_LOG;
    }

    @Override
    public ParseResult parse(String line) {
        if (line == null || line.isBlank()) {
            return ParseResult.failure("empty line");
        }
        Matcher m = COMBINED.matcher(line);
        if (!m.matches()) {
            return ParseResult.failure("not a combined/common access log line");
        }

        LocalDateTime eventTime;
        try {
            // Convert to UTC so events from servers in different time zones line up.
            eventTime = OffsetDateTime.parse(m.group("time"), TIMESTAMP)
                    .withOffsetSameInstant(ZoneOffset.UTC)
                    .toLocalDateTime();
        } catch (DateTimeParseException e) {
            return ParseResult.failure("invalid timestamp");
        }

        int status = Integer.parseInt(m.group("status")); // safe: regex guarantees 3 digits
        if (status < 100 || status > 599) {
            return ParseResult.failure("invalid HTTP status " + status);
        }

        String user = m.group("user");
        String request = m.group("request");
        return ParseResult.success(new ParsedEvent(
                eventTime,
                null, // access logs do not contain the server's host name
                SourceType.ACCESS_LOG,
                severityFor(status),
                EventType.HTTP_REQUEST,
                m.group("ip"),
                "-".equals(user) ? null : user,
                status,
                request.isEmpty() ? "-" : request + " -> " + status,
                line));
    }

    static Severity severityFor(int status) {
        if (status >= 500) {
            return Severity.ERROR;   // server-side failure
        }
        if (status >= 400) {
            return Severity.WARNING; // client error: 404 scans, 401/403 probing ...
        }
        return Severity.INFO;
    }
}
