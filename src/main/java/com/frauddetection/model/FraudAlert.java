package com.frauddetection.model;

import com.frauddetection.model.enums.AlertSeverity;
import com.frauddetection.model.enums.ReviewStatus;
import com.frauddetection.model.enums.RiskLevel;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.Objects;

/**
 * Represents a fraud investigation alert mapping directly to the 'fraud_alerts' MySQL table.
 * Enforces consistency between isResolved flag and resolution metadata.
 */
public class FraudAlert {

    private Long alertId;
    private Long transactionId;
    private AlertSeverity severity;
    private String alertSummary;
    private String alertMessage;
    private boolean isResolved;
    private String resolvedBy;
    private Instant resolvedAt;
    private String resolutionNotes;
    private Long unresolvedTxId;
    private Instant createdAt;

    // Enriched display fields for admin alerts queue
    private String senderAccountNumber;
    private String recipientAccountNumber;
    private BigDecimal amount;
    private Integer riskScore;
    private RiskLevel riskLevel;
    private ReviewStatus reviewStatus;

    public FraudAlert() {
        this.severity = AlertSeverity.MEDIUM;
        this.isResolved = false;
    }

    public FraudAlert(Long alertId, Long transactionId, AlertSeverity severity, 
                      String alertSummary, String alertMessage, boolean isResolved, 
                      String resolvedBy, Instant resolvedAt, String resolutionNotes, 
                      Long unresolvedTxId, Instant createdAt) {
        this.alertId = alertId;
        this.transactionId = transactionId;
        this.severity = severity != null ? severity : AlertSeverity.MEDIUM;
        this.alertSummary = alertSummary;
        this.alertMessage = alertMessage;
        this.isResolved = isResolved;
        this.resolvedBy = resolvedBy;
        this.resolvedAt = resolvedAt;
        this.resolutionNotes = resolutionNotes;
        this.unresolvedTxId = unresolvedTxId;
        this.createdAt = createdAt;
    }

    public Long getAlertId() {
        return alertId;
    }

    public void setAlertId(Long alertId) {
        this.alertId = alertId;
    }

    public Long getTransactionId() {
        return transactionId;
    }

    public void setTransactionId(Long transactionId) {
        this.transactionId = transactionId;
    }

    public AlertSeverity getSeverity() {
        return severity;
    }

    public void setSeverity(AlertSeverity severity) {
        this.severity = severity;
    }

    public String getAlertSummary() {
        return alertSummary;
    }

    public void setAlertSummary(String alertSummary) {
        this.alertSummary = alertSummary;
    }

    public String getAlertMessage() {
        return alertMessage;
    }

    public void setAlertMessage(String alertMessage) {
        this.alertMessage = alertMessage;
    }

    public boolean isResolved() {
        return isResolved;
    }

    public void setResolved(boolean resolved) {
        isResolved = resolved;
    }

    public String getResolvedBy() {
        return resolvedBy;
    }

    public void setResolvedBy(String resolvedBy) {
        this.resolvedBy = resolvedBy;
    }

    public Instant getResolvedAt() {
        return resolvedAt;
    }

    public void setResolvedAt(Instant resolvedAt) {
        this.resolvedAt = resolvedAt;
    }

    public String getResolutionNotes() {
        return resolutionNotes;
    }

    public void setResolutionNotes(String resolutionNotes) {
        this.resolutionNotes = resolutionNotes;
    }

    public Long getUnresolvedTxId() {
        return unresolvedTxId;
    }

    public void setUnresolvedTxId(Long unresolvedTxId) {
        this.unresolvedTxId = unresolvedTxId;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }

    public String getSenderAccountNumber() {
        return senderAccountNumber;
    }

    public void setSenderAccountNumber(String senderAccountNumber) {
        this.senderAccountNumber = senderAccountNumber;
    }

    public String getRecipientAccountNumber() {
        return recipientAccountNumber;
    }

    public void setRecipientAccountNumber(String recipientAccountNumber) {
        this.recipientAccountNumber = recipientAccountNumber;
    }

    public BigDecimal getAmount() {
        return amount;
    }

    public void setAmount(BigDecimal amount) {
        this.amount = amount;
    }

    public Integer getRiskScore() {
        return riskScore;
    }

    public void setRiskScore(Integer riskScore) {
        this.riskScore = riskScore;
    }

    public RiskLevel getRiskLevel() {
        return riskLevel;
    }

    public void setRiskLevel(RiskLevel riskLevel) {
        this.riskLevel = riskLevel;
    }

    public ReviewStatus getReviewStatus() {
        return reviewStatus;
    }

    public void setReviewStatus(ReviewStatus reviewStatus) {
        this.reviewStatus = reviewStatus;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof FraudAlert that)) return false;
        return Objects.equals(alertId, that.alertId);
    }

    @Override
    public int hashCode() {
        return Objects.hashCode(alertId);
    }

    @Override
    public String toString() {
        return "FraudAlert{" +
                "alertId=" + alertId +
                ", transactionId=" + transactionId +
                ", severity=" + severity +
                ", alertSummary='" + alertSummary + '\'' +
                ", isResolved=" + isResolved +
                ", resolvedBy='" + resolvedBy + '\'' +
                ", resolvedAt=" + resolvedAt +
                ", createdAt=" + createdAt +
                '}';
    }
}

