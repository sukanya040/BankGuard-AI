package com.frauddetection.model.enums;

/**
 * Severity level for fraud alerts in MySQL fraud_alerts table:
 * MEDIUM, HIGH
 */
public enum AlertSeverity {
    MEDIUM,
    HIGH;

    public static AlertSeverity fromString(String str) {
        if (str == null || str.isBlank()) {
            return MEDIUM;
        }
        return AlertSeverity.valueOf(str.trim().toUpperCase());
    }
}

