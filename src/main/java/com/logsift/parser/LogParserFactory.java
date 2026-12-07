package com.logsift.parser;

import com.logsift.domain.SourceType;
import org.springframework.stereotype.Component;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Factory that returns the right LogParser for a SourceType.
 * Spring injects every bean implementing LogParser into the List (constructor injection),
 * so a new parser class annotated with @Component is picked up automatically.
 */
@Component
public class LogParserFactory {

    private final Map<SourceType, LogParser> parsers = new EnumMap<>(SourceType.class);

    public LogParserFactory(List<LogParser> parserBeans) {
        for (LogParser parser : parserBeans) {
            LogParser previous = parsers.put(parser.sourceType(), parser);
            if (previous != null) {
                // Fail fast at startup instead of silently using one of two parsers.
                throw new IllegalStateException("Two parsers registered for " + parser.sourceType()
                        + ": " + previous.getClass().getSimpleName()
                        + " and " + parser.getClass().getSimpleName());
            }
        }
    }

    public LogParser getParser(SourceType sourceType) {
        LogParser parser = parsers.get(sourceType);
        if (parser == null) {
            throw new IllegalArgumentException("No parser registered for source type " + sourceType);
        }
        return parser;
    }
}
