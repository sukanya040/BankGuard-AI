package com.frauddetection.model;

import com.frauddetection.model.enums.ReviewStatus;
import com.frauddetection.model.enums.RiskLevel;
import com.frauddetection.model.enums.TransactionChannel;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.Objects;

/**
 * Represents a financial transfer record mapping directly to the 'transactions' MySQL table.
 * Preserves the architectural distinction between immutable initial risk metrics
 * and mutable administrative review states.
 */
public class Transaction {

    public static final String DEFAULT_TRANSACTION_TYPE = "SIMULATED_TRANSFER";
    public static final String DEFAULT_CURRENCY = "INR";

    private Long transactionId;
    private Long senderAccountId;
    private Long recipientAccountId;
    private BigDecimal amount;
    private String currency;
    private String transactionType;
    private TransactionChannel channel;
    private int initialRiskScore;
    private int currentRiskScore;
    private RiskLevel initialRiskLevel;
    private RiskLevel currentRiskLevel;
    private String flaggedRules;
    private ReviewStatus reviewStatus;
    private String reviewedBy;
    private Instant reviewedAt;
    private Instant transactionTimestamp;

    public Transaction() {
        this.currency = DEFAULT_CURRENCY;
        this.transactionType = DEFAULT_TRANSACTION_TYPE;
        this.channel = TransactionChannel.ONLINE_BANKING;
        this.reviewStatus = ReviewStatus.PENDING;
    }

    public Transaction(Long transactionId, Long senderAccountId, Long recipientAccountId, 
                       BigDecimal amount, String currency, String transactionType, 
                       TransactionChannel channel, int initialRiskScore, int currentRiskScore, 
                       RiskLevel initialRiskLevel, RiskLevel currentRiskLevel, 
                       String flaggedRules, ReviewStatus reviewStatus, String reviewedBy, 
                       Instant reviewedAt, Instant transactionTimestamp) {
        this.transactionId = transactionId;
        this.senderAccountId = senderAccountId;
        this.recipientAccountId = recipientAccountId;
        this.amount = amount;
        this.currency = currency != null ? currency : DEFAULT_CURRENCY;
        this.transactionType = transactionType != null ? transactionType : DEFAULT_TRANSACTION_TYPE;
        this.channel = channel != null ? channel : TransactionChannel.ONLINE_BANKING;
        this.initialRiskScore = initialRiskScore;
        this.currentRiskScore = currentRiskScore;
        this.initialRiskLevel = initialRiskLevel != null ? initialRiskLevel : RiskLevel.fromScore(initialRiskScore);
        this.currentRiskLevel = currentRiskLevel != null ? currentRiskLevel : RiskLevel.fromScore(currentRiskScore);
        this.flaggedRules = flaggedRules;
        this.reviewStatus = reviewStatus != null ? reviewStatus : ReviewStatus.PENDING;
        this.reviewedBy = reviewedBy;
        this.reviewedAt = reviewedAt;
        this.transactionTimestamp = transactionTimestamp;
    }

    public Long getTransactionId() {
        return transactionId;
    }

    public void setTransactionId(Long transactionId) {
        this.transactionId = transactionId;
    }

    public Long getSenderAccountId() {
        return senderAccountId;
    }

    public void setSenderAccountId(Long senderAccountId) {
        this.senderAccountId = senderAccountId;
    }

    public Long getRecipientAccountId() {
        return recipientAccountId;
    }

    public void setRecipientAccountId(Long recipientAccountId) {
        this.recipientAccountId = recipientAccountId;
    }

    public BigDecimal getAmount() {
        return amount;
    }

    public void setAmount(BigDecimal amount) {
        this.amount = amount;
    }

    public String getCurrency() {
        return currency;
    }

    public void setCurrency(String currency) {
        this.currency = currency;
    }

    public String getTransactionType() {
        return transactionType;
    }

    public void setTransactionType(String transactionType) {
        this.transactionType = transactionType;
    }

    public TransactionChannel getChannel() {
        return channel;
    }

    public void setChannel(TransactionChannel channel) {
        this.channel = channel;
    }

    public int getInitialRiskScore() {
        return initialRiskScore;
    }

    public void setInitialRiskScore(int initialRiskScore) {
        this.initialRiskScore = initialRiskScore;
        this.initialRiskLevel = RiskLevel.fromScore(initialRiskScore);
    }

    public int getCurrentRiskScore() {
        return currentRiskScore;
    }

    public void setCurrentRiskScore(int currentRiskScore) {
        this.currentRiskScore = currentRiskScore;
        this.currentRiskLevel = RiskLevel.fromScore(currentRiskScore);
    }

    public RiskLevel getInitialRiskLevel() {
        return initialRiskLevel;
    }

    public void setInitialRiskLevel(RiskLevel initialRiskLevel) {
        this.initialRiskLevel = initialRiskLevel;
    }

    public RiskLevel getCurrentRiskLevel() {
        return currentRiskLevel;
    }

    public void setCurrentRiskLevel(RiskLevel currentRiskLevel) {
        this.currentRiskLevel = currentRiskLevel;
    }

    public String getFlaggedRules() {
        return flaggedRules;
    }

    public void setFlaggedRules(String flaggedRules) {
        this.flaggedRules = flaggedRules;
    }

    public ReviewStatus getReviewStatus() {
        return reviewStatus;
    }

    public void setReviewStatus(ReviewStatus reviewStatus) {
        this.reviewStatus = reviewStatus;
    }

    public String getReviewedBy() {
        return reviewedBy;
    }

    public void setReviewedBy(String reviewedBy) {
        this.reviewedBy = reviewedBy;
    }

    public Instant getReviewedAt() {
        return reviewedAt;
    }

    public void setReviewedAt(Instant reviewedAt) {
        this.reviewedAt = reviewedAt;
    }

    public Instant getTransactionTimestamp() {
        return transactionTimestamp;
    }

    public void setTransactionTimestamp(Instant transactionTimestamp) {
        this.transactionTimestamp = transactionTimestamp;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof Transaction that)) return false;
        return Objects.equals(transactionId, that.transactionId);
    }

    @Override
    public int hashCode() {
        return Objects.hashCode(transactionId);
    }

    @Override
    public String toString() {
        return "Transaction{" +
                "transactionId=" + transactionId +
                ", senderAccountId=" + senderAccountId +
                ", recipientAccountId=" + recipientAccountId +
                ", amount=" + amount +
                ", currency='" + currency + '\'' +
                ", channel=" + channel +
                ", initialRiskScore=" + initialRiskScore +
                ", currentRiskScore=" + currentRiskScore +
                ", initialRiskLevel=" + initialRiskLevel +
                ", currentRiskLevel=" + currentRiskLevel +
                ", reviewStatus=" + reviewStatus +
                ", reviewedBy='" + reviewedBy + '\'' +
                ", reviewedAt=" + reviewedAt +
                ", transactionTimestamp=" + transactionTimestamp +
                '}';
    }
}

