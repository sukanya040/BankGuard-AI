package com.frauddetection.service;

import com.frauddetection.config.DatabaseConfig;
import com.frauddetection.dao.AccountDAO;
import com.frauddetection.dao.FraudAlertDAO;
import com.frauddetection.dao.InvestigationNoteDAO;
import com.frauddetection.dao.NotificationDAO;
import com.frauddetection.dao.TransactionDAO;
import com.frauddetection.model.Account;
import com.frauddetection.model.FraudAlert;
import com.frauddetection.model.InvestigationNote;
import com.frauddetection.model.Notification;
import com.frauddetection.model.Transaction;
import com.frauddetection.model.enums.NotificationType;
import com.frauddetection.model.enums.ReviewDecision;
import com.frauddetection.model.enums.ReviewStatus;
import com.frauddetection.model.enums.RiskLevel;
import com.frauddetection.security.RoleGuard;
import com.frauddetection.security.UserSession;
import com.frauddetection.security.ValidationException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Service orchestrating the Administrator Investigation Workflow.
 * Coordinates case status transitions, immutable audit notes, alert resolution,
 * customer notifications, and confirmed genuine score resets atomically.
 *
 * <p><b>Strict Invariant:</b> Only administrators can record decisions.
 * When a transaction is confirmed genuine, ONLY its current_risk_score is reset to 0
 * and current_risk_level to LOW; the immutable initial_risk_score, initial_risk_level,
 * and sender account-level risk scores are NEVER modified.</p>
 */
public class InvestigationService {

    private static final Logger logger = LoggerFactory.getLogger(InvestigationService.class);

    private final TransactionDAO transactionDAO;
    private final AccountDAO accountDAO;
    private final FraudAlertDAO fraudAlertDAO;
    private final InvestigationNoteDAO investigationNoteDAO;
    private final NotificationDAO notificationDAO;

    public InvestigationService() {
        this(new TransactionDAO(), new AccountDAO(), new FraudAlertDAO(),
             new InvestigationNoteDAO(), new NotificationDAO());
    }

    public InvestigationService(TransactionDAO transactionDAO, AccountDAO accountDAO,
                                FraudAlertDAO fraudAlertDAO, InvestigationNoteDAO investigationNoteDAO,
                                NotificationDAO notificationDAO) {
        this.transactionDAO = transactionDAO;
        this.accountDAO = accountDAO;
        this.fraudAlertDAO = fraudAlertDAO;
        this.investigationNoteDAO = investigationNoteDAO;
        this.notificationDAO = notificationDAO;
    }

    /**
     * Records an official administrative investigation decision atomically.
     *
     * @param session authenticated administrator session
     * @param transactionId the transaction under review
     * @param decision the official decision
     * @param notes mandatory investigator rationale notes
     * @return InvestigationResult
     */
    public InvestigationResult recordDecision(UserSession session, Long transactionId, ReviewDecision decision, String notes) {
        RoleGuard.requireAdmin(session);

        if (transactionId == null) {
            throw new ValidationException("Transaction ID cannot be null.");
        }
        if (decision == null) {
            throw new ValidationException("Investigation decision must be specified.");
        }
        if (notes == null || notes.trim().isEmpty()) {
            throw new ValidationException("Investigation notes are mandatory when recording a decision.");
        }

        Connection conn = null;
        try {
            conn = DatabaseConfig.getConnection();
            return recordDecision(conn, session, transactionId, decision, notes, true);
        } catch (SQLException e) {
            logger.error("Database connection failure while recording investigation decision: {}", e.getMessage(), e);
            throw new RuntimeException("Database error during investigation processing: " + e.getMessage(), e);
        }
    }

    /**
     * Executes the investigation decision within an explicit JDBC transaction.
     */
    public InvestigationResult recordDecision(Connection conn, UserSession session, Long transactionId,
                                              ReviewDecision decision, String notes, boolean shouldCloseConnection) {
        RoleGuard.requireAdmin(session);

        if (transactionId == null) {
            throw new ValidationException("Transaction ID cannot be null.");
        }
        if (decision == null) {
            throw new ValidationException("Investigation decision must be specified.");
        }
        if (notes == null || notes.trim().isEmpty()) {
            throw new ValidationException("Investigation notes are mandatory when recording a decision.");
        }

        boolean committed = false;
        try {
            conn.setAutoCommit(false);

            // 1. Fetch transaction record with exclusive lock
            Optional<Transaction> optTx = transactionDAO.findById(conn, transactionId, true);
            if (optTx.isEmpty()) {
                throw new ValidationException("Transaction #" + transactionId + " does not exist.");
            }
            Transaction tx = optTx.get();

            int previousRiskScore = tx.getCurrentRiskScore();
            int updatedRiskScore;
            RiskLevel updatedRiskLevel;

            // 2. Determine updated risk scores based on decision
            if (decision == ReviewDecision.CONFIRMED_GENUINE) {
                // When confirmed genuine, reset ONLY that transaction's current risk score to zero and level to LOW
                updatedRiskScore = 0;
                updatedRiskLevel = RiskLevel.LOW;
                logger.info("Admin {} confirmed transaction #{} as GENUINE. Resetting current risk to 0 (LOW).",
                        session.getUserId(), transactionId);
            } else {
                // All other decisions preserve the current risk score and level
                updatedRiskScore = tx.getCurrentRiskScore();
                updatedRiskLevel = tx.getCurrentRiskLevel();
            }

            Instant now = Instant.now();
            ReviewStatus newStatus = ReviewStatus.valueOf(decision.name());

            // 3. Update transaction review status and mutable risk scores
            boolean txUpdated = transactionDAO.updateReview(conn, transactionId, newStatus,
                    updatedRiskScore, updatedRiskLevel, session.getUserId(), now);
            if (!txUpdated) {
                throw new SQLException("Failed to update transaction #" + transactionId + " review status.");
            }

            // Update in-memory transaction entity
            tx.setCurrentRiskScore(updatedRiskScore);
            tx.setCurrentRiskLevel(updatedRiskLevel);
            tx.setReviewStatus(newStatus);
            tx.setReviewedBy(session.getUserId());
            tx.setReviewedAt(now);

            // 4. Locate associated fraud alert if one exists
            List<FraudAlert> alerts = fraudAlertDAO.findByTransactionId(conn, transactionId);
            FraudAlert alert = alerts.isEmpty() ? null : alerts.get(0);
            Long alertId = alert != null ? alert.getAlertId() : null;
            boolean alertResolved = false;

            // 5. If terminal decision (CONFIRMED_GENUINE or CONFIRMED_FRAUD) and alert exists, resolve alert
            if (alert != null && !alert.isResolved()) {
                if (decision == ReviewDecision.CONFIRMED_GENUINE || decision == ReviewDecision.CONFIRMED_FRAUD) {
                    fraudAlertDAO.resolveAlert(conn, alert.getAlertId(), session.getUserId(), now, notes.trim());
                    alertResolved = true;
                    logger.info("Resolved fraud alert #{} for transaction #{} with decision {}",
                            alert.getAlertId(), transactionId, decision);
                }
            }

            // 6. Record append-only immutable InvestigationNote
            InvestigationNote note = new InvestigationNote();
            note.setTransactionId(transactionId);
            note.setAlertId(alertId);
            note.setAdminId(session.getUserId());
            note.setDecision(decision);
            note.setNotes(notes.trim());
            note.setPreviousRiskScore(previousRiskScore);
            note.setUpdatedRiskScore(updatedRiskScore);
            note.setCreatedAt(now);

            Long noteId = investigationNoteDAO.insert(conn, note);
            if (noteId == null) {
                throw new SQLException("Failed to insert audit investigation note for transaction #" + transactionId);
            }

            // 7. Dispatch generic, customer-safe notification to sender account owner
            Long notificationId = null;
            Optional<Account> optSender = accountDAO.findById(conn, tx.getSenderAccountId(), false);
            if (optSender.isPresent()) {
                Account senderAccount = optSender.get();
                Notification notification = new Notification();
                notification.setUserId(senderAccount.getUserId());
                notification.setTransactionId(transactionId);
                notification.setAlertId(alertId);
                notification.setNotificationType(NotificationType.ACCOUNT_NOTICE);
                notification.setTitle("Transaction Security Review Update");
                notification.setMessage(buildCustomerSafeNotice(decision, transactionId));
                notification.setCreatedAt(now);

                notificationId = notificationDAO.insert(conn, notification);
            }

            // 8. Commit entire atomic transaction
            conn.commit();
            committed = true;

            String userMessage = String.format("Decision '%s' recorded successfully for transaction #%d.",
                    decision.name(), transactionId);

            return new InvestigationResult(
                    transactionId,
                    decision,
                    previousRiskScore,
                    updatedRiskScore,
                    updatedRiskLevel,
                    noteId,
                    alertResolved,
                    alertId,
                    notificationId,
                    userMessage,
                    session.getUserId(),
                    now
            );

        } catch (ValidationException e) {
            rollbackQuietly(conn, committed);
            throw e;
        } catch (SQLException e) {
            rollbackQuietly(conn, committed);
            logger.error("SQL failure recording decision for transaction #{}: {}", transactionId, e.getMessage(), e);
            throw new RuntimeException("Database error recording decision: " + e.getMessage(), e);
        } catch (Exception e) {
            rollbackQuietly(conn, committed);
            logger.error("Unexpected failure recording decision for transaction #{}: {}", transactionId, e.getMessage(), e);
            throw new RuntimeException("System error recording decision: " + e.getMessage(), e);
        } finally {
            if (shouldCloseConnection && conn != null) {
                try {
                    conn.setAutoCommit(true);
                } catch (SQLException ex) {
                    logger.warn("Failed to restore autoCommit: {}", ex.getMessage());
                }
                try {
                    conn.close();
                } catch (SQLException ex) {
                    logger.error("Failed to close connection: {}", ex.getMessage(), ex);
                }
            }
        }
    }

    /**
     * Builds generic customer-safe notice wording that NEVER reveals internal rules,
     * scores, thresholds, investigator rationale, or AI explanations.
     */
    public static String buildCustomerSafeNotice(ReviewDecision decision, Long txId) {
        return switch (decision) {
            case CONFIRMED_GENUINE ->
                    "A routine security review of your transaction #" + txId +
                    " has been completed. The transfer has been verified and confirmed. No further action is required.";
            case CONFIRMED_FRAUD ->
                    "A security review identified unauthorized activity on transaction #" + txId +
                    ". The transaction has been flagged for investigation. Please contact customer support immediately.";
            case UNDER_INVESTIGATION ->
                    "Transaction #" + txId +
                    " is currently undergoing standard security verification. We will update you once the review is completed.";
            case ESCALATED ->
                    "Transaction #" + txId +
                    " has been referred for elevated security assessment. Our team will contact you if additional details are required.";
        };
    }

    private void rollbackQuietly(Connection conn, boolean committed) {
        if (!committed && conn != null) {
            try {
                conn.rollback();
                logger.info("Rolled back investigation decision transaction successfully.");
            } catch (SQLException ex) {
                logger.error("Failed to rollback connection: {}", ex.getMessage(), ex);
            }
        }
    }
}
