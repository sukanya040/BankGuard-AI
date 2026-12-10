package com.frauddetection.model.enums;

/**
 * Status of a bank account in the accounts table.
 */
public enum AccountStatus {
    ACTIVE,
    SUSPENDED;

    public static AccountStatus fromString(String statusStr) {
        if (statusStr == null || statusStr.isBlank()) {
            return ACTIVE;
        }
        return AccountStatus.valueOf(statusStr.trim().toUpperCase());
    }
}

