package com.logsift.parser;

import com.logsift.domain.SourceType;

/**
 * Strategy interface: one implementation per log format. The ingestion code only depends
 * on this interface, so supporting a new format means adding one new class
 * (Open/Closed principle) - nothing else changes.
 */
public interface LogParser {

    /** The format this parser handles; used by LogParserFactory to pick it. */
    SourceType sourceType();

    /**
     * Parse one line. Must never throw for bad input: malformed lines return
     * ParseResult.Failure so a single bad line cannot abort an upload.
     */
    ParseResult parse(String line);
}
