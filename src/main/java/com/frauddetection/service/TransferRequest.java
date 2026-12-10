package com.frauddetection.service;

import com.frauddetection.model.enums.TransactionChannel;
import com.frauddetection.security.ValidationException;

import java.math.BigDecimal;

/**
 * Transfer Request Value Object.
 * Encapsulates transfer initiation parameters and validates format integrity.
 */
public class TransferRequest {

    private final String senderUserId;
    private final Long senderAccountId;
    private final String recipientAccountNumber;
    private final BigDecimal amount;
    private final String description;
    private final TransactionChannel channel;

    public TransferRequest(String senderUserId, Long senderAccountId, String recipientAccountNumber, BigDecimal amount, String description) {
        this(senderUserId, senderAccountId, recipientAccountNumber, amount, description, TransactionChannel.ONLINE_BANKING);
    }

    public TransferRequest(String senderUserId, Long senderAccountId, String recipientAccountNumber, BigDecimal amount, String description, TransactionChannel channel) {
        this.senderUserId = senderUserId;
        this.senderAccountId = senderAccountId;
        this.recipientAccountNumber = recipientAccountNumber != null ? recipientAccountNumber.trim() : null;
        this.amount = amount;
        this.description = description != null ? description.trim() : "";
        this.channel = channel != null ? channel : TransactionChannel.ONLINE_BANKING;
    }

    public void validate() {
        if (senderUserId == null || senderUserId.isBlank()) {
            throw new ValidationException("Sender authentication is required.");
        }
        if (senderAccountId == null || senderAccountId <= 0) {
            throw new ValidationException("Sender account is required.");
        }
        if (recipientAccountNumber == null || recipientAccountNumber.isBlank()) {
            throw new ValidationException("Recipient account number is required.");
        }
        if (amount == null) {
            throw new ValidationException("Transfer amount is required.");
        }
        if (amount.compareTo(BigDecimal.ZERO) <= 0) {
            throw new ValidationException("Transfer amount must be strictly greater than zero.");
        }
        if (amount.scale() > 2) {
            throw new ValidationException("Transfer amount cannot have more than 2 decimal places (paise precision).");
        }
        // Column check: DECIMAL(15, 2) maximum is 999,999,999,999.99
        if (amount.compareTo(new BigDecimal("999999999999.99")) > 0) {
            throw new ValidationException("Transfer amount exceeds maximum transaction limit.");
        }
    }

    public String getSenderUserId() {
        return senderUserId;
    }

    public Long getSenderAccountId() {
        return senderAccountId;
    }

    public String getRecipientAccountNumber() {
        return recipientAccountNumber;
    }

    public BigDecimal getAmount() {
        return amount;
    }

    public String getDescription() {
        return description;
    }

    public TransactionChannel getChannel() {
        return channel;
    }
}

