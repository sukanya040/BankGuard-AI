package com.frauddetection.model.enums;

/**
 * Transaction initiation channel defined in MySQL transactions table:
 * ONLINE_BANKING, MOBILE_APP, ATM, POS
 */
public enum TransactionChannel {
    ONLINE_BANKING,
    MOBILE_APP,
    ATM,
    POS;

    public static TransactionChannel fromString(String str) {
        if (str == null || str.isBlank()) {
            return ONLINE_BANKING;
        }
        return TransactionChannel.valueOf(str.trim().toUpperCase());
    }
}

