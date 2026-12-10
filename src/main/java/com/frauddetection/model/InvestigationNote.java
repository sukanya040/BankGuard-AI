package com.frauddetection.model;

import com.frauddetection.model.enums.ReviewDecision;

import java.time.Instant;
import java.util.Objects;

/**
 * Represents an append-only immutable administrative investigation note mapping to 'investigation_notes'.
 * Records forensic decisions, risk score changes, and case notes.
 */
public class InvestigationNote {

    private Long noteId;
    private Long transactionId;
    private Long alertId;
    private String adminId;
    private ReviewDecision decision;
    private String notes;
    private int previousRiskScore;
    private int updatedRiskScore;
    private Instant createdAt;

    public InvestigationNote() {
        this.decision = ReviewDecision.UNDER_INVESTIGATION;
    }

    public InvestigationNote(Long noteId, Long transactionId, Long alertId, 
                             String adminId, ReviewDecision decision, String notes, 
                             int previousRiskScore, int updatedRiskScore, Instant createdAt) {
        this.noteId = noteId;
        this.transactionId = transactionId;
        this.alertId = alertId;
        this.adminId = adminId;
        this.decision = decision != null ? decision : ReviewDecision.UNDER_INVESTIGATION;
        this.notes = notes;
        this.previousRiskScore = previousRiskScore;
        this.updatedRiskScore = updatedRiskScore;
        this.createdAt = createdAt;
    }

    public Long getNoteId() {
        return noteId;
    }

    public void setNoteId(Long noteId) {
        this.noteId = noteId;
    }

    public Long getTransactionId() {
        return transactionId;
    }

    public void setTransactionId(Long transactionId) {
        this.transactionId = transactionId;
    }

    public Long getAlertId() {
        return alertId;
    }

    public void setAlertId(Long alertId) {
        this.alertId = alertId;
    }

    public String getAdminId() {
        return adminId;
    }

    public void setAdminId(String adminId) {
        this.adminId = adminId;
    }

    public ReviewDecision getDecision() {
        return decision;
    }

    public void setDecision(ReviewDecision decision) {
        this.decision = decision;
    }

    public String getNotes() {
        return notes;
    }

    public void setNotes(String notes) {
        this.notes = notes;
    }

    public int getPreviousRiskScore() {
        return previousRiskScore;
    }

    public void setPreviousRiskScore(int previousRiskScore) {
        this.previousRiskScore = previousRiskScore;
    }

    public int getUpdatedRiskScore() {
        return updatedRiskScore;
    }

    public void setUpdatedRiskScore(int updatedRiskScore) {
        this.updatedRiskScore = updatedRiskScore;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof InvestigationNote that)) return false;
        return Objects.equals(noteId, that.noteId);
    }

    @Override
    public int hashCode() {
        return Objects.hashCode(noteId);
    }

    @Override
    public String toString() {
        return "InvestigationNote{" +
                "noteId=" + noteId +
                ", transactionId=" + transactionId +
                ", alertId=" + alertId +
                ", adminId='" + adminId + '\'' +
                ", decision=" + decision +
                ", previousRiskScore=" + previousRiskScore +
                ", updatedRiskScore=" + updatedRiskScore +
                ", createdAt=" + createdAt +
                '}';
    }
}

