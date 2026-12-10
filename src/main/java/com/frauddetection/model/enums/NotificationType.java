package com.frauddetection.model.enums;

/**
 * Type of notification in MySQL notifications table:
 * TRANSACTION_CONFIRMATION, FRAUD_ALERT, ACCOUNT_NOTICE
 */
public enum NotificationType {
    TRANSACTION_CONFIRMATION,
    FRAUD_ALERT,
    ACCOUNT_NOTICE;

    public static NotificationType fromString(String str) {
        if (str == null || str.isBlank()) {
            return TRANSACTION_CONFIRMATION;
        }
        return NotificationType.valueOf(str.trim().toUpperCase());
    }
}

