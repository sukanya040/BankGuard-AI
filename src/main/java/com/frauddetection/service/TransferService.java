package com.frauddetection.service;

import com.frauddetection.config.DatabaseConfig;
import com.frauddetection.dao.*;
import com.frauddetection.model.Account;
import com.frauddetection.model.FraudAlert;
import com.frauddetection.model.Notification;
import com.frauddetection.model.Profile;
import com.frauddetection.model.Transaction;
import com.frauddetection.model.enums.*;
import com.frauddetection.security.RoleGuard;
import com.frauddetection.security.ValidationException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.math.BigDecimal;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

/**
 * Atomic Transfer Processing Service.
 * Coordinates financial debit/credit ledger updates, real-time fraud scoring,
 * alert creation, notifications, and account-level risk recalculation
 * within a single ACID JDBC transaction.
 *
 * <p><b>Business Invariant:</b> Suspicious transactions are NEVER held or blocked
 * solely due to high risk scores. They are processed normally, and an administrator
 * alert is dispatched asynchronously post-processing.</p>
 */
public class TransferService {

    private static final Logger logger = LoggerFactory.getLogger(TransferService.class);

    // In-memory concurrent request protection against duplicate rapid submissions
    private static final ConcurrentHashMap<Long, Boolean> activeTransfers = new ConcurrentHashMap<>();

    // Tracks caller-owned connections whose rollback failed to prevent unsafe reuse
    private static final Set<Connection> taintedConnections = Collections.newSetFromMap(new WeakHashMap<>());

    private final AccountDAO accountDAO;
    private final TransactionDAO transactionDAO;
    private final FraudAlertDAO fraudAlertDAO;
    private final NotificationDAO notificationDAO;
    private final ProfileDAO profileDAO;
    private final FraudRuleEngine fraudRuleEngine;
    private final AccountRiskService accountRiskService;

    public TransferService() {
        this(new AccountDAO(), new TransactionDAO(), new FraudAlertDAO(),
             new NotificationDAO(), new ProfileDAO(), new FraudRuleEngine(), new AccountRiskService());
    }

    public TransferService(AccountDAO accountDAO, TransactionDAO transactionDAO, FraudAlertDAO fraudAlertDAO,
                           NotificationDAO notificationDAO, ProfileDAO profileDAO,
                           FraudRuleEngine fraudRuleEngine, AccountRiskService accountRiskService) {
        this.accountDAO = accountDAO;
        this.transactionDAO = transactionDAO;
        this.fraudAlertDAO = fraudAlertDAO;
        this.notificationDAO = notificationDAO;
        this.profileDAO = profileDAO;
        this.fraudRuleEngine = fraudRuleEngine;
        this.accountRiskService = accountRiskService;
    }

    /**
     * Executes a complete simulated money transfer atomically within a single JDBC transaction.
     *
     * @param request the validated transfer parameters
     * @return TransferResult containing ledger reference, updated balance, and scoring metadata
     * @throws ValidationException on domain or validation rejection
     * @throws RuntimeException on database or system failure
     */
    public TransferResult executeTransfer(TransferRequest request) {
        if (request == null) {
            throw new ValidationException("Transfer request cannot be null.");
        }
        request.validate();

        Long senderAccountId = request.getSenderAccountId();

        // 1. In-memory deduplication: prevent double execution for the same sender
        if (activeTransfers.putIfAbsent(senderAccountId, Boolean.TRUE) != null) {
            logger.warn("Rejected duplicate concurrent transfer request for account ID {}", senderAccountId);
            throw new ValidationException("A transfer is currently in progress for this account. Please wait.");
        }

        try {
            return processAtomicTransfer(request);
        } finally {
            activeTransfers.remove(senderAccountId);
        }
    }

    TransferResult processAtomicTransfer(TransferRequest request) {
        Connection conn = null;
        try {
            conn = DatabaseConfig.getConnection();
            return processAtomicTransfer(conn, request, true);
        } catch (SQLException e) {
            logger.error("Failed to acquire database connection: {}", e.getMessage(), e);
            throw new RuntimeException("Database error during transfer processing: " + e.getMessage(), e);
        }
    }

    /**
     * Checks if a connection has been marked as tainted due to an earlier rollback failure.
     *
     * @param conn the connection to check
     * @return true if tainted, false otherwise
     */
    public static boolean isConnectionTainted(Connection conn) {
        if (conn == null || taintedConnections.isEmpty()) {
            return false;
        }
        try {
            return taintedConnections.contains(conn);
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Checks if a thrown exception contains a suppressed signal indicating that the
     * underlying connection suffered a rollback failure and MUST be discarded.
     *
     * @param t the throwable to inspect
     * @return true if discard is required, false otherwise
     */
    public static boolean isConnectionDiscardRequired(Throwable t) {
        if (t == null) return false;
        for (Throwable s : t.getSuppressed()) {
            if (s.getMessage() != null && s.getMessage().contains("MUST be discarded")) {
                return true;
            }
        }
        return false;
    }

    /**
     * Executes the transfer on the provided connection.
     *
     * <p><b>Connection Lifecycle & Ownership Contract:</b>
     * <ul>
     *   <li>When {@code shouldCloseConnection} is {@code true}, this service owns the connection.
     *       Upon normal completion or successful rollback, autoCommit is restored and the connection is closed.
     *       If rollback fails, the connection is tainted; this service explicitly evicts it from the
     *       HikariCP pool, bypasses {@code setAutoCommit(true)}, and closes it so it is destroyed and never reused.</li>
     *   <li>When {@code shouldCloseConnection} is {@code false}, the caller owns the connection.
     *       This service will NEVER close or reset {@code autoCommit} on this connection.
     *       If an error occurs and rollback succeeds, the connection remains in transaction state.
     *       <b>CRITICAL:</b> If rollback fails on a caller-owned connection, the connection is in a
     *       corrupted/tainted state with uncommitted partial writes. This service will NOT reset or close
     *       the connection, but will attach a suppressed {@link SQLException} with an explicit discard
     *       directive and mark it as tainted. <b>The caller MUST discard/close this connection immediately and NEVER reuse or
     *       return it to a connection pool.</b></li>
     * </ul>
     * </p>
     *
     * @param conn active database connection
     * @param request the validated transfer request
     * @param shouldCloseConnection true if this service owns the connection, false if caller retains ownership
     * @return TransferResult
     */
    public TransferResult processAtomicTransfer(Connection conn, TransferRequest request, boolean shouldCloseConnection) {
        if (conn != null && isConnectionTainted(conn)) {
            throw new IllegalStateException("Connection is in a tainted state because a previous rollback failed. It must be discarded and cannot be reused.");
        }

        boolean committed = false;
        boolean rollbackAttempted = false;
        boolean rollbackSucceeded = false;
        TransferResult result = null;

        try {
            conn.setAutoCommit(false);

            // Step 1: Verify sender account existence and authenticated customer ownership
            Optional<Account> optSender = accountDAO.findById(conn, request.getSenderAccountId(), false);
            if (optSender.isEmpty()) {
                throw new ValidationException("Sender account not found.");
            }
            Account senderInitial = optSender.get();
            if (!senderInitial.getUserId().equals(request.getSenderUserId())) {
                logger.warn("Security Alert: User {} attempted to transfer from account {} owned by {}",
                        request.getSenderUserId(), senderInitial.getAccountId(), senderInitial.getUserId());
                throw new ValidationException("Authorization failed: sender account does not belong to the authenticated user.");
            }

            // Step 2: Resolve recipient account by account number
            Optional<Account> optRecipient = accountDAO.findByAccountNumber(conn, request.getRecipientAccountNumber(), false);
            if (optRecipient.isEmpty()) {
                throw new ValidationException("Recipient account number '" + request.getRecipientAccountNumber() + "' does not exist.");
            }
            Account recipientInitial = optRecipient.get();

            // Step 3: Prohibit self-transfers
            if (senderInitial.getAccountId().equals(recipientInitial.getAccountId())) {
                throw new ValidationException("Self-transfers are not permitted. Recipient must be a different account.");
            }

            // Step 4: Deadlock prevention — Lock both accounts in consistent account ID order (min ID first)
            Long firstLockId = Math.min(senderInitial.getAccountId(), recipientInitial.getAccountId());
            Long secondLockId = Math.max(senderInitial.getAccountId(), recipientInitial.getAccountId());

            Optional<Account> lockedFirst = accountDAO.findById(conn, firstLockId, true);
            Optional<Account> lockedSecond = accountDAO.findById(conn, secondLockId, true);

            if (lockedFirst.isEmpty() || lockedSecond.isEmpty()) {
                throw new IllegalStateException("Failed to acquire exclusive lock on transfer accounts.");
            }

            Account lockedSender = firstLockId.equals(senderInitial.getAccountId()) ? lockedFirst.get() : lockedSecond.get();
            Account lockedRecipient = firstLockId.equals(recipientInitial.getAccountId()) ? lockedFirst.get() : lockedSecond.get();

            // Step 5: Validate account operational status
            if (lockedSender.getStatus() != AccountStatus.ACTIVE) {
                throw new ValidationException("Sender account is " + lockedSender.getStatus() + ". Transfers are not permitted.");
            }
            if (lockedRecipient.getStatus() != AccountStatus.ACTIVE) {
                throw new ValidationException("Recipient account is " + lockedRecipient.getStatus() + ". Transfers are not permitted.");
            }

            // Step 6: Validate sufficient funds
            if (lockedSender.getBalance().compareTo(request.getAmount()) < 0) {
                throw new ValidationException(String.format("Insufficient funds. Available balance: ₹%s, requested: ₹%s",
                        lockedSender.getBalance().toPlainString(), request.getAmount().toPlainString()));
            }

            // Step 7: Real-time heuristic fraud detection scoring (prior to inserting current transaction)
            Instant now = Instant.now();
            FraudRuleEngine.ScoringResult scoring = fraudRuleEngine.evaluate(
                    conn, lockedSender.getAccountId(), request.getAmount(), now
            );
            int riskScore = scoring.riskScore();
            RiskLevel riskLevel = scoring.riskLevel();
            String flaggedRulesJson = scoring.flaggedRulesJson();

            // Step 8: Update account balances atomically (debit sender, credit recipient)
            BigDecimal newSenderBalance = lockedSender.getBalance().subtract(request.getAmount());
            BigDecimal newRecipientBalance = lockedRecipient.getBalance().add(request.getAmount());

            accountDAO.updateBalance(conn, lockedSender.getAccountId(), newSenderBalance);
            accountDAO.updateBalance(conn, lockedRecipient.getAccountId(), newRecipientBalance);

            // Step 9: Insert financial transaction ledger record
            Transaction tx = new Transaction();
            tx.setSenderAccountId(lockedSender.getAccountId());
            tx.setRecipientAccountId(lockedRecipient.getAccountId());
            tx.setAmount(request.getAmount());
            tx.setCurrency(Transaction.DEFAULT_CURRENCY);
            tx.setTransactionType(Transaction.DEFAULT_TRANSACTION_TYPE);
            tx.setChannel(request.getChannel());
            tx.setInitialRiskScore(riskScore);
            tx.setCurrentRiskScore(riskScore);
            tx.setInitialRiskLevel(riskLevel);
            tx.setCurrentRiskLevel(riskLevel);
            tx.setFlaggedRules(flaggedRulesJson);
            tx.setReviewStatus(ReviewStatus.PENDING);
            tx.setReviewedBy(null);
            tx.setReviewedAt(null);
            tx.setTransactionTimestamp(now);

            Long transactionId = transactionDAO.insert(conn, tx);
            if (transactionId == null) {
                throw new SQLException("Failed to retrieve generated transaction ID.");
            }

            // Step 10: Generate administrator fraud alert for elevated transactions (risk >= 30: MEDIUM or HIGH)
            boolean alertGenerated = false;
            Long alertId = null;
            if (riskScore >= 30) {
                AlertSeverity severity = (riskLevel == RiskLevel.HIGH) ? AlertSeverity.HIGH : AlertSeverity.MEDIUM;
                String summary = generateAlertSummary(scoring, request.getAmount());
                String message = generateAlertMessage(scoring, request.getAmount(), transactionId, lockedSender, lockedRecipient);

                FraudAlert alert = new FraudAlert();
                alert.setTransactionId(transactionId);
                alert.setSeverity(severity);
                alert.setAlertSummary(summary);
                alert.setAlertMessage(message);
                alert.setResolved(false);
                alert.setCreatedAt(now);

                alertId = fraudAlertDAO.insert(conn, alert);
                alertGenerated = true;
                logger.info("Generated fraud alert #{} for transaction #{} (risk: {} / {})",
                        alertId, transactionId, riskScore, riskLevel);

                // Notify active administrators
                List<Profile> admins = profileDAO.findByRole(conn, UserRole.ADMIN);
                for (Profile admin : admins) {
                    Notification adminNotif = new Notification();
                    adminNotif.setUserId(admin.getId());
                    adminNotif.setTransactionId(transactionId);
                    adminNotif.setAlertId(alertId);
                    adminNotif.setNotificationType(NotificationType.FRAUD_ALERT);
                    adminNotif.setTitle("Suspicious Transaction Flagged: #" + transactionId);
                    adminNotif.setMessage(String.format("Transaction #%d (INR %s) triggered %s risk (%d/100). Summary: %s",
                            transactionId, request.getAmount().toPlainString(), riskLevel.name(), riskScore, summary));
                    adminNotif.setCreatedAt(now);
                    notificationDAO.insert(conn, adminNotif);
                }
            }

            // Step 11: In-app customer notifications (Generic — NO fraud rules, scores, or thresholds leaked!)
            Notification senderNotif = new Notification();
            senderNotif.setUserId(lockedSender.getUserId());
            senderNotif.setTransactionId(transactionId);
            senderNotif.setNotificationType(NotificationType.TRANSACTION_CONFIRMATION);
            senderNotif.setTitle("Transfer Successful");
            senderNotif.setMessage(String.format("Simulated transfer of INR %s to account %s was completed successfully. Ref: #%d",
                    request.getAmount().toPlainString(), lockedRecipient.getAccountNumber(), transactionId));
            senderNotif.setCreatedAt(now);
            notificationDAO.insert(conn, senderNotif);

            Notification recipientNotif = new Notification();
            recipientNotif.setUserId(lockedRecipient.getUserId());
            recipientNotif.setTransactionId(transactionId);
            recipientNotif.setNotificationType(NotificationType.TRANSACTION_CONFIRMATION);
            recipientNotif.setTitle("Funds Received");
            recipientNotif.setMessage(String.format("You received a transfer of INR %s from account %s. Ref: #%d",
                    request.getAmount().toPlainString(), lockedSender.getAccountNumber(), transactionId));
            recipientNotif.setCreatedAt(now);
            notificationDAO.insert(conn, recipientNotif);

            // Step 12: Recalculate account-level risk scores
            AccountRiskService.AccountRiskResult senderRisk = accountRiskService.calculateAccountRisk(conn, lockedSender.getAccountId());
            accountDAO.updateRisk(conn, lockedSender.getAccountId(), senderRisk.score(), senderRisk.level());

            // Prepare all necessary TransferResult data BEFORE committing
            String userMessage = String.format("Transfer of ₹%s processed successfully. Reference: #%d",
                    request.getAmount().toPlainString(), transactionId);

            result = new TransferResult(
                    transactionId,
                    lockedSender.getAccountId(),
                    lockedRecipient.getAccountId(),
                    request.getAmount(),
                    newSenderBalance,
                    riskScore,
                    riskLevel,
                    flaggedRulesJson,
                    alertGenerated,
                    alertId,
                    userMessage
            );

            // Commit the entire transaction atomically
            conn.commit();
            committed = true;

            // Trigger post-commit hooks / logging
            onPostCommitSuccess(conn, result);

            return result;

        } catch (ValidationException e) {
            if (!committed) {
                rollbackAttempted = true;
                SQLException rbError = rollbackQuietly(conn);
                rollbackSucceeded = (rbError == null);
                if (!rollbackSucceeded) {
                    handleRollbackFailure(conn, shouldCloseConnection, e, rbError);
                }
                throw e;
            } else {
                logger.error("Post-commit validation error on transfer #{}: {}", result != null ? result.getTransactionId() : "unknown", e.getMessage(), e);
                throw new TransferPostCommitException(
                        String.format("Transfer #%d was permanently committed to the database, but a post-commit validation error occurred. Do NOT retry this transfer.",
                                result != null ? result.getTransactionId() : -1), e, result);
            }
        } catch (TransferPostCommitException e) {
            // Already a post-commit exception: rethrow directly, do NOT wrap again
            throw e;
        } catch (SQLException e) {
            if (!committed) {
                logger.error("Database error during transfer execution: {}", e.getMessage(), e);
                rollbackAttempted = true;
                SQLException rbError = rollbackQuietly(conn);
                rollbackSucceeded = (rbError == null);
                RuntimeException ex = new RuntimeException("Database error during transfer processing: " + e.getMessage(), e);
                if (!rollbackSucceeded) {
                    handleRollbackFailure(conn, shouldCloseConnection, ex, rbError);
                }
                throw ex;
            } else {
                logger.error("Post-commit database error on transfer #{}: {}", result != null ? result.getTransactionId() : "unknown", e.getMessage(), e);
                throw new TransferPostCommitException(
                        String.format("Transfer #%d was permanently committed to the database, but a post-commit database error occurred. Do NOT retry this transfer.",
                                result != null ? result.getTransactionId() : -1), e, result);
            }
        } catch (RuntimeException e) {
            if (!committed) {
                logger.error("Unexpected runtime error during transfer execution: {}", e.getMessage(), e);
                rollbackAttempted = true;
                SQLException rbError = rollbackQuietly(conn);
                rollbackSucceeded = (rbError == null);
                if (!rollbackSucceeded) {
                    handleRollbackFailure(conn, shouldCloseConnection, e, rbError);
                }
                throw e;
            } else {
                logger.error("Unexpected post-commit runtime error on transfer #{}: {}", result != null ? result.getTransactionId() : "unknown", e.getMessage(), e);
                throw new TransferPostCommitException(
                        String.format("Transfer #%d was permanently committed to the database, but an unexpected error occurred during post-commit processing. Do NOT retry this transfer.",
                                result != null ? result.getTransactionId() : -1), e, result);
            }
        } catch (Exception e) {
            if (!committed) {
                logger.error("Unexpected checked exception during transfer execution: {}", e.getMessage(), e);
                rollbackAttempted = true;
                SQLException rbError = rollbackQuietly(conn);
                rollbackSucceeded = (rbError == null);
                RuntimeException ex = new RuntimeException("System error during transfer processing: " + e.getMessage(), e);
                if (!rollbackSucceeded) {
                    handleRollbackFailure(conn, shouldCloseConnection, ex, rbError);
                }
                throw ex;
            } else {
                logger.error("Unexpected post-commit error on transfer #{}: {}", result != null ? result.getTransactionId() : "unknown", e.getMessage(), e);
                throw new TransferPostCommitException(
                        String.format("Transfer #%d was permanently committed to the database, but an error occurred during post-commit processing. Do NOT retry this transfer.",
                                result != null ? result.getTransactionId() : -1), e, result);
            }
        } finally {
            if (shouldCloseConnection && conn != null) {
                try {
                    // Only restore auto-commit if the transaction either successfully committed
                    // OR if rollback succeeded cleanly without leaving dirty uncommitted state.
                    // If rollback failed on an uncommitted connection, never call setAutoCommit(true)
                    // as that could trigger an accidental commit of dirty state.
                    if (committed || (rollbackAttempted && rollbackSucceeded)) {
                        try {
                            conn.setAutoCommit(true);
                        } catch (SQLException e) {
                            logger.warn("Could not reset autoCommit to true before closing connection: {}", e.getMessage());
                        }
                    }
                } finally {
                    try {
                        conn.close();
                    } catch (SQLException e) {
                        logger.error("Error closing connection: {}", e.getMessage(), e);
                    }
                }
            }
        }
    }

    private void handleRollbackFailure(Connection conn, boolean shouldCloseConnection, Throwable targetException, SQLException rollbackError) {
        if (shouldCloseConnection) {
            // Service-owned connection: explicitly evict from HikariCP pool so it is destroyed upon close()
            logger.warn("Rollback failed on service-owned connection. Evicting connection from pool.");
            evictConnection(conn);
            if (targetException != null && rollbackError != null) {
                targetException.addSuppressed(new SQLException(
                        "Transaction rollback failed on service-owned connection. Connection has been evicted from the pool and will be destroyed upon close.",
                        rollbackError));
            }
        } else {
            // Caller-owned connection: do NOT close or reset. Mark as tainted and clearly signal caller to discard.
            if (conn != null) {
                taintedConnections.add(conn);
            }
            logger.error("CRITICAL: Transaction rollback failed on caller-owned connection. Connection is TAINTED with uncommitted changes and MUST be discarded by the caller; do not reuse or return to pool: {}",
                    rollbackError != null ? rollbackError.getMessage() : "unknown", rollbackError);
            if (targetException != null && rollbackError != null) {
                targetException.addSuppressed(new SQLException(
                        "Transaction rollback failed on caller-owned connection. The connection is in a tainted/dirty state with uncommitted changes and MUST be discarded by the caller; do not reuse or return to pool.",
                        rollbackError));
            }
        }
    }

    /**
     * Evicts a tainted connection from the HikariCP pool so that it is physically
     * destroyed rather than being returned to the pool for reuse.
     * Overridable by tests to verify eviction behavior offline.
     *
     * @param conn the tainted connection to evict
     */
    protected void evictConnection(Connection conn) {
        DatabaseConfig.evictConnection(conn);
    }

    /**
     * Hook invoked immediately following successful transaction commit.
     */
    protected void onPostCommitSuccess(Connection conn, TransferResult result) {
        logger.info("Transfer completed successfully: txId={}, sender={}, recipient={}, amount={}, newSenderBal={}",
                result.getTransactionId(), result.getSenderAccountId(), result.getRecipientAccountId(),
                result.getAmount(), result.getNewSenderBalance());
    }

    private SQLException rollbackQuietly(Connection conn) {
        if (conn != null) {
            try {
                conn.rollback();
                logger.info("Rolled back transfer transaction successfully.");
                return null;
            } catch (SQLException ex) {
                logger.error("Failed to rollback connection: {}", ex.getMessage(), ex);
                return ex;
            } catch (Exception ex) {
                logger.error("Unexpected error during connection rollback: {}", ex.getMessage(), ex);
                return new SQLException("Unexpected error during connection rollback: " + ex.getMessage(), ex);
            }
        }
        return null;
    }

    private static String generateAlertSummary(FraudRuleEngine.ScoringResult scoring, BigDecimal amount) {
        List<String> names = scoring.triggeredRules().stream()
                .map(FraudRuleEngine.RuleMatch::name)
                .collect(Collectors.toList());
        if (names.isEmpty()) {
            return "Elevated Risk Transaction Alert";
        }
        return "Elevated Risk: " + String.join(", ", names);
    }

    private static String generateAlertMessage(FraudRuleEngine.ScoringResult scoring, BigDecimal amount,
                                               Long txId, Account sender, Account recipient) {
        StringBuilder sb = new StringBuilder();
        sb.append(String.format("Transaction #%d of INR %s from account %s to %s flagged with %s risk (%d/100).\n",
                txId, amount.toPlainString(), sender.getAccountNumber(), recipient.getAccountNumber(),
                scoring.riskLevel().name(), scoring.riskScore()));
        sb.append("Triggered detection heuristics:\n");
        for (FraudRuleEngine.RuleMatch match : scoring.triggeredRules()) {
            sb.append(String.format(" • [%s] (+%d pts): %s\n", match.ruleId(), match.weight(), match.details()));
        }
        return sb.toString().trim();
    }
}

