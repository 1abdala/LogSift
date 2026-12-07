package com.logsift.domain;

/** The log format a file is in. Each value has exactly one LogParser implementation. */
public enum SourceType {
    /** Linux auth.log / syslog lines (sshd, sudo, cron ...). */
    AUTH_LOG,
    /** Apache / Nginx access log in "combined" (or "common") format. */
    ACCESS_LOG
}
