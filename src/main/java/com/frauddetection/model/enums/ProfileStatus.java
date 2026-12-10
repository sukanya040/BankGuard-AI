package com.frauddetection.model.enums;

/**
 * Status of a user profile in the profiles table.
 */
public enum ProfileStatus {
    ACTIVE,
    SUSPENDED;

    public static ProfileStatus fromString(String statusStr) {
        if (statusStr == null || statusStr.isBlank()) {
            return ACTIVE;
        }
        return ProfileStatus.valueOf(statusStr.trim().toUpperCase());
    }
}

