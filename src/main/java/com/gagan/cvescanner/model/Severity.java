package com.gagan.cvescanner.model;

public enum Severity {
    NONE,
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL,
    UNKNOWN;

    public static Severity fromCvss(Double score) {
        if (score == null) {
            return UNKNOWN;
        }
        if (score == 0.0d) {
            return NONE;
        }
        if (score < 4.0d) {
            return LOW;
        }
        if (score < 7.0d) {
            return MEDIUM;
        }
        if (score < 9.0d) {
            return HIGH;
        }
        return CRITICAL;
    }
}
