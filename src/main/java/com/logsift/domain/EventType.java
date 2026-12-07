package com.logsift.domain;

/**
 * What kind of event a line represents. Classified once at parse time so that rules and
 * statistics can use an indexed equality filter instead of scanning messages with LIKE.
 */
public enum EventType {
    LOGIN_FAILURE,
    LOGIN_SUCCESS,
    HTTP_REQUEST,
    OTHER
}
