package com.frauddetection.model.enums;

/**
 * Administrative investigation decision recorded in MySQL investigation_notes table:
 * UNDER_INVESTIGATION, CONFIRMED_GENUINE, CONFIRMED_FRAUD, ESCALATED
 */
public enum ReviewDecision {
    UNDER_INVESTIGATION,
    CONFIRMED_GENUINE,
    CONFIRMED_FRAUD,
    ESCALATED;

    public static ReviewDecision fromString(String str) {
        if (str == null || str.isBlank()) {
            return UNDER_INVESTIGATION;
        }
        return ReviewDecision.valueOf(str.trim().toUpperCase());
    }
}

