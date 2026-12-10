package com.frauddetection.model.enums;

/**
 * Administrative review status in MySQL transactions table:
 * PENDING, UNDER_INVESTIGATION, CONFIRMED_GENUINE, CONFIRMED_FRAUD, ESCALATED
 */
public enum ReviewStatus {
    PENDING,
    UNDER_INVESTIGATION,
    CONFIRMED_GENUINE,
    CONFIRMED_FRAUD,
    ESCALATED;

    public static ReviewStatus fromString(String str) {
        if (str == null || str.isBlank()) {
            return PENDING;
        }
        return ReviewStatus.valueOf(str.trim().toUpperCase());
    }
}

