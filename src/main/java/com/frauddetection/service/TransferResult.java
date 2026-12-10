package com.frauddetection.service;

import com.frauddetection.model.enums.RiskLevel;

import java.math.BigDecimal;

/**
 * Result data transfer object returned upon transfer completion.
 */
public class TransferResult {

    private final Long transactionId;
    private final Long senderAccountId;
    private final Long recipientAccountId;
    private final BigDecimal amount;
    private final BigDecimal newSenderBalance;
    private final int riskScore;
    private final RiskLevel riskLevel;
    private final String flaggedRules;
    private final boolean alertGenerated;
    private final Long alertId;
    private final String message;

    public TransferResult(Long transactionId, Long senderAccountId, Long recipientAccountId,
                          BigDecimal amount, BigDecimal newSenderBalance,
                          int riskScore, RiskLevel riskLevel, String flaggedRules,
                          boolean alertGenerated, Long alertId, String message) {
        this.transactionId = transactionId;
        this.senderAccountId = senderAccountId;
        this.recipientAccountId = recipientAccountId;
        this.amount = amount;
        this.newSenderBalance = newSenderBalance;
        this.riskScore = riskScore;
        this.riskLevel = riskLevel;
        this.flaggedRules = flaggedRules;
        this.alertGenerated = alertGenerated;
        this.alertId = alertId;
        this.message = message;
    }

    public Long getTransactionId() {
        return transactionId;
    }

    public Long getSenderAccountId() {
        return senderAccountId;
    }

    public Long getRecipientAccountId() {
        return recipientAccountId;
    }

    public BigDecimal getAmount() {
        return amount;
    }

    public BigDecimal getNewSenderBalance() {
        return newSenderBalance;
    }

    public int getRiskScore() {
        return riskScore;
    }

    public RiskLevel getRiskLevel() {
        return riskLevel;
    }

    public String getFlaggedRules() {
        return flaggedRules;
    }

    public boolean isAlertGenerated() {
        return alertGenerated;
    }

    public Long getAlertId() {
        return alertId;
    }

    public String getMessage() {
        return message;
    }

    @Override
    public String toString() {
        return "TransferResult{" +
                "transactionId=" + transactionId +
                ", amount=" + amount +
                ", newSenderBalance=" + newSenderBalance +
                ", riskScore=" + riskScore +
                ", riskLevel=" + riskLevel +
                ", alertGenerated=" + alertGenerated +
                '}';
    }
}

