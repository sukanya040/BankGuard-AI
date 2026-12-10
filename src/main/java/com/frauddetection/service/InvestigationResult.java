package com.frauddetection.service;

import com.frauddetection.model.enums.ReviewDecision;
import com.frauddetection.model.enums.RiskLevel;

import java.time.Instant;

/**
 * Result of an administrative investigation decision recorded atomically.
 */
public class InvestigationResult {

    private final Long transactionId;
    private final ReviewDecision decision;
    private final int previousRiskScore;
    private final int updatedRiskScore;
    private final RiskLevel updatedRiskLevel;
    private final Long noteId;
    private final boolean alertResolved;
    private final Long alertId;
    private final Long notificationId;
    private final String message;
    private final String adminId;
    private final Instant timestamp;

    public InvestigationResult(Long transactionId, ReviewDecision decision, int previousRiskScore,
                               int updatedRiskScore, RiskLevel updatedRiskLevel, Long noteId,
                               boolean alertResolved, Long alertId, Long notificationId, String message) {
        this(transactionId, decision, previousRiskScore, updatedRiskScore, updatedRiskLevel,
                noteId, alertResolved, alertId, notificationId, message, null, Instant.now());
    }

    public InvestigationResult(Long transactionId, ReviewDecision decision, int previousRiskScore,
                               int updatedRiskScore, RiskLevel updatedRiskLevel, Long noteId,
                               boolean alertResolved, Long alertId, Long notificationId, String message,
                               String adminId, Instant timestamp) {
        this.transactionId = transactionId;
        this.decision = decision;
        this.previousRiskScore = previousRiskScore;
        this.updatedRiskScore = updatedRiskScore;
        this.updatedRiskLevel = updatedRiskLevel;
        this.noteId = noteId;
        this.alertResolved = alertResolved;
        this.alertId = alertId;
        this.notificationId = notificationId;
        this.message = message;
        this.adminId = adminId;
        this.timestamp = timestamp != null ? timestamp : Instant.now();
    }

    public Long getTransactionId() {
        return transactionId;
    }

    public ReviewDecision getDecision() {
        return decision;
    }

    public int getPreviousRiskScore() {
        return previousRiskScore;
    }

    public int getUpdatedRiskScore() {
        return updatedRiskScore;
    }

    public int getUpdatedScore() {
        return updatedRiskScore;
    }

    public RiskLevel getUpdatedRiskLevel() {
        return updatedRiskLevel;
    }

    public RiskLevel getUpdatedLevel() {
        return updatedRiskLevel;
    }

    public Long getNoteId() {
        return noteId;
    }

    public boolean isAlertResolved() {
        return alertResolved;
    }

    public Long getAlertId() {
        return alertId;
    }

    public Long getNotificationId() {
        return notificationId;
    }

    public boolean isNotificationCreated() {
        return notificationId != null;
    }

    public String getMessage() {
        return message;
    }

    public String getAdminId() {
        return adminId;
    }

    public Instant getTimestamp() {
        return timestamp;
    }

    @Override
    public String toString() {
        return "InvestigationResult{" +
                "transactionId=" + transactionId +
                ", decision=" + decision +
                ", previousRiskScore=" + previousRiskScore +
                ", updatedRiskScore=" + updatedRiskScore +
                ", updatedRiskLevel=" + updatedRiskLevel +
                ", noteId=" + noteId +
                ", alertResolved=" + alertResolved +
                ", alertId=" + alertId +
                ", notificationId=" + notificationId +
                ", message='" + message + '\'' +
                ", adminId='" + adminId + '\'' +
                ", timestamp=" + timestamp +
                '}';
    }
}
