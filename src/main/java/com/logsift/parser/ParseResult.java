package com.logsift.parser;

/**
 * Result of parsing one line: either Success or Failure, never an exception.
 * "sealed" means these are the ONLY two implementations, so a switch over a ParseResult
 * is checked by the compiler for exhaustiveness (no default branch needed).
 */
public sealed interface ParseResult permits ParseResult.Success, ParseResult.Failure {

    record Success(ParsedEvent event) implements ParseResult {
    }

    record Failure(String reason) implements ParseResult {
    }

    static ParseResult success(ParsedEvent event) {
        return new Success(event);
    }

    static ParseResult failure(String reason) {
        return new Failure(reason);
    }
}
