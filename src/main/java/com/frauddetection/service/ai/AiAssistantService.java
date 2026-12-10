package com.frauddetection.service.ai;

import com.frauddetection.dao.AccountDAO;
import com.frauddetection.dao.AiChatHistoryDAO;
import com.frauddetection.dao.FraudAlertDAO;
import com.frauddetection.dao.InvestigationNoteDAO;
import com.frauddetection.dao.TransactionDAO;
import com.frauddetection.model.Account;
import com.frauddetection.model.AiChatHistory;
import com.frauddetection.model.FraudAlert;
import com.frauddetection.model.InvestigationNote;
import com.frauddetection.model.Transaction;
import com.frauddetection.security.RoleGuard;
import com.frauddetection.security.UserSession;
import com.frauddetection.security.ValidationException;
import com.frauddetection.service.AccountRiskService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

/**
 * Forensic AI Advisory Assistant Service.
 * Accessible strictly by authorized administrators during forensic investigations.
 *
 * <p><b>Core Security Invariants:</b>
 * <ul>
 *   <li>Only administrators with active sessions can access this assistant.</li>
 *   <li>The assistant operates purely as an advisory decision-support tool. It has NO capability
 *       to execute SQL, modify database records, alter risk scores, or record official decisions.</li>
 *   <li>Grounds all telemetry directly in confirmed database facts; never invents records.</li>
 *   <li>Clearly distinguishes confirmed database facts from advisory interpretations.</li>
 *   <li>When no AI provider or API key is configured, outputs a clearly labelled unavailable notice
 *       with database fact telemetry, rather than pretending an AI response was generated.</li>
 * </ul>
 * </p>
 */
public class AiAssistantService {

    private static final Logger logger = LoggerFactory.getLogger(AiAssistantService.class);
    private static final DateTimeFormatter TIME_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
            .withZone(ZoneId.of("UTC"));

    private final AiProviderClient providerClient;
    private final TransactionDAO transactionDAO;
    private final AccountDAO accountDAO;
    private final FraudAlertDAO fraudAlertDAO;
    private final InvestigationNoteDAO investigationNoteDAO;
    private final AiChatHistoryDAO aiChatHistoryDAO;
    private final AccountRiskService accountRiskService;

    public AiAssistantService() {
        this(new GeminiAiProviderClient(), new TransactionDAO(), new AccountDAO(),
             new FraudAlertDAO(), new InvestigationNoteDAO(), new AiChatHistoryDAO(),
             new AccountRiskService());
    }

    public AiAssistantService(AiProviderClient providerClient, TransactionDAO transactionDAO,
                              AccountDAO accountDAO, FraudAlertDAO fraudAlertDAO,
                              InvestigationNoteDAO investigationNoteDAO, AiChatHistoryDAO aiChatHistoryDAO,
                              AccountRiskService accountRiskService) {
        this.providerClient = providerClient != null ? providerClient : new GeminiAiProviderClient();
        this.transactionDAO = transactionDAO;
        this.accountDAO = accountDAO;
        this.fraudAlertDAO = fraudAlertDAO;
        this.investigationNoteDAO = investigationNoteDAO;
        this.aiChatHistoryDAO = aiChatHistoryDAO;
        this.accountRiskService = accountRiskService;
    }

    public AiProviderClient getProviderClient() {
        return providerClient;
    }

    /**
     * Queries the AI assistant for forensic advice on a specific transaction.
     *
     * @param session administrator user session
     * @param transactionId transaction reference under investigation
     * @param prompt question or query from the investigator
     * @return AiChatResponse
     */
    public AiChatResponse askAssistant(UserSession session, Long transactionId, String prompt) {
        Connection conn = null;
        boolean shouldClose = false;
        try {
            conn = com.frauddetection.config.DatabaseConfig.getConnection();
            shouldClose = true;
        } catch (Exception e) {
            logger.debug("Database pool unavailable for AI Assistant; proceeding with DAO defaults: {}", e.getMessage());
        }
        return askAssistant(conn, session, transactionId, prompt, shouldClose);
    }

    /**
     * Queries the AI assistant using a provided or caller-managed connection.
     */
    public AiChatResponse askAssistant(Connection conn, UserSession session, Long transactionId, String prompt, boolean shouldClose) {
        RoleGuard.requireAdmin(session);

        if (transactionId == null) {
            throw new ValidationException("Transaction ID cannot be null.");
        }
        if (prompt == null || prompt.trim().isEmpty()) {
            throw new ValidationException("Prompt cannot be empty.");
        }

        try {
            // 1. Retrieve transaction details
            Transaction tx;
            try {
                Optional<Transaction> optTx = (conn != null)
                        ? transactionDAO.findById(conn, transactionId, false)
                        : transactionDAO.findById(transactionId);
                if (optTx.isEmpty()) {
                    throw new ValidationException("Transaction #" + transactionId + " not found.");
                }
                tx = optTx.get();
            } catch (SQLException e) {
                logger.error("Database error retrieving transaction #{}: {}", transactionId, e.getMessage(), e);
                throw new RuntimeException("Database error loading transaction: " + e.getMessage(), e);
            }

            // 2. Retrieve grounded database facts
            Account sender = null;
            Account recipient = null;
            AccountRiskService.AccountRiskResult senderRisk = null;
            TransactionDAO.Transaction30DayStats stats = null;
            List<Transaction> recentTransactions = Collections.emptyList();
            List<FraudAlert> alerts = Collections.emptyList();
            List<InvestigationNote> notes = Collections.emptyList();

            try {
                if (tx.getSenderAccountId() != null) {
                    sender = (conn != null)
                            ? accountDAO.findById(conn, tx.getSenderAccountId(), false).orElse(null)
                            : accountDAO.findById(tx.getSenderAccountId()).orElse(null);
                    recentTransactions = (conn != null)
                            ? transactionDAO.findBySenderAccountId(conn, tx.getSenderAccountId(), 5)
                            : transactionDAO.findBySenderAccountId(tx.getSenderAccountId(), 5);
                    Instant thirtyDaysAgo = Instant.now().minus(Duration.ofDays(30));
                    try {
                        stats = transactionDAO.get30DayStatistics(conn, tx.getSenderAccountId(), thirtyDaysAgo);
                    } catch (Exception ex) {
                        logger.debug("30-day stats unavailable: {}", ex.getMessage());
                    }
                    try {
                        senderRisk = accountRiskService.calculateAccountRisk(conn, tx.getSenderAccountId());
                    } catch (Exception ex) {
                        logger.debug("Account risk unavailable: {}", ex.getMessage());
                    }
                }
                if (tx.getRecipientAccountId() != null) {
                    recipient = (conn != null)
                            ? accountDAO.findById(conn, tx.getRecipientAccountId(), false).orElse(null)
                            : accountDAO.findById(tx.getRecipientAccountId()).orElse(null);
                }
                alerts = (conn != null)
                        ? fraudAlertDAO.findByTransactionId(conn, transactionId)
                        : fraudAlertDAO.findByTransactionId(transactionId);
                notes = (conn != null)
                        ? investigationNoteDAO.findByTransactionId(conn, transactionId)
                        : investigationNoteDAO.findByTransactionId(transactionId);
            } catch (Exception e) {
                logger.warn("Non-fatal issue retrieving supplemental investigation context: {}", e.getMessage());
            }

            FraudAlert alert = alerts.isEmpty() ? null : alerts.get(0);
            Instant now = Instant.now();
            String responseText;
            boolean isConfigured = providerClient.isConfigured();

            // 3. Dispatch to AI provider or generate clear unconfigured advisory message
            if (isConfigured) {
                String systemPrompt = buildSystemPrompt(tx, sender, recipient, senderRisk, stats, recentTransactions, alert, notes);
                String groundedUserPrompt = buildGroundedUserPrompt(tx, sender, recipient, alert, prompt.trim());
                try {
                    responseText = providerClient.generateResponse(systemPrompt, groundedUserPrompt);
                } catch (Exception e) {
                    logger.warn("AI provider error during response generation: {}", e.getMessage());
                    responseText = buildProviderErrorMessage(e.getMessage(), tx, sender, recipient, alert);
                }
            } else {
                // Unconfigured provider: clearly labelled notice with grounded fact summary and checklist
                responseText = buildUnconfiguredNotice(tx, sender, recipient, senderRisk, stats, alert);
            }

            // 4. Persist dialogue to ai_chat_history
            Long chatId = null;
            try {
                AiChatHistory chat = new AiChatHistory();
                chat.setAdminId(session.getUserId());
                chat.setTransactionId(transactionId);
                chat.setAlertId(alert != null ? alert.getAlertId() : null);
                chat.setPrompt(prompt.trim());
                chat.setResponse(responseText);
                chat.setCreatedAt(now);

                chatId = (conn != null)
                        ? aiChatHistoryDAO.insert(conn, chat)
                        : aiChatHistoryDAO.insert(chat);
            } catch (SQLException e) {
                logger.error("Failed to persist AI chat dialogue to database: {}", e.getMessage(), e);
            }

            return new AiChatResponse(chatId, transactionId, session.getUserId(), prompt.trim(), responseText, isConfigured,
                    isConfigured ? providerClient.getProviderName() : "UNCONFIGURED", now);
        } finally {
            if (shouldClose && conn != null) {
                try {
                    conn.close();
                } catch (SQLException ignored) {}
            }
        }
    }

    /**
     * Retrieves chat dialogue history for a specific transaction investigation.
     */
    public List<AiChatHistory> getChatHistory(UserSession session, Long transactionId) {
        RoleGuard.requireAdmin(session);
        if (transactionId == null) {
            return Collections.emptyList();
        }
        try (Connection conn = com.frauddetection.config.DatabaseConfig.getConnection()) {
            return getChatHistory(conn, session, transactionId);
        } catch (Exception e) {
            try {
                return aiChatHistoryDAO.findByTransactionIdAsc(transactionId);
            } catch (SQLException ex) {
                logger.error("Failed to load chat history for transaction #{}: {}", transactionId, ex.getMessage(), ex);
                throw new RuntimeException("Database error loading chat history: " + ex.getMessage(), ex);
            }
        }
    }

    public List<AiChatHistory> getChatHistory(Connection conn, UserSession session, Long transactionId) {
        RoleGuard.requireAdmin(session);
        if (transactionId == null) {
            return Collections.emptyList();
        }
        try {
            return (conn != null)
                    ? aiChatHistoryDAO.findByTransactionIdAsc(conn, transactionId)
                    : aiChatHistoryDAO.findByTransactionIdAsc(transactionId);
        } catch (SQLException e) {
            logger.error("Failed to load chat history for transaction #{}: {}", transactionId, e.getMessage(), e);
            throw new RuntimeException("Database error loading chat history: " + e.getMessage(), e);
        }
    }

    /**
     * Clears conversation history for the specified transaction.
     */
    public boolean clearChatHistory(UserSession session, Long transactionId) {
        RoleGuard.requireAdmin(session);
        if (transactionId == null) {
            return false;
        }
        try (Connection conn = com.frauddetection.config.DatabaseConfig.getConnection()) {
            return clearChatHistory(conn, session, transactionId);
        } catch (Exception e) {
            try {
                return aiChatHistoryDAO.deleteByTransactionId(transactionId);
            } catch (SQLException ex) {
                logger.error("Failed to clear chat history for transaction #{}: {}", transactionId, ex.getMessage(), ex);
                throw new RuntimeException("Database error clearing chat history: " + ex.getMessage(), ex);
            }
        }
    }

    public boolean clearChatHistory(Connection conn, UserSession session, Long transactionId) {
        RoleGuard.requireAdmin(session);
        if (transactionId == null) {
            return false;
        }
        try {
            boolean deleted = (conn != null)
                    ? aiChatHistoryDAO.deleteByTransactionId(conn, transactionId)
                    : aiChatHistoryDAO.deleteByTransactionId(transactionId);
            logger.info("Admin {} cleared AI chat history for transaction #{}", session.getUserId(), transactionId);
            return deleted;
        } catch (SQLException e) {
            logger.error("Failed to clear chat history for transaction #{}: {}", transactionId, e.getMessage(), e);
            throw new RuntimeException("Database error clearing chat history: " + e.getMessage(), e);
        }
    }

    private String buildSystemPrompt(Transaction tx, Account sender, Account recipient,
                                     AccountRiskService.AccountRiskResult senderRisk,
                                     TransactionDAO.Transaction30DayStats stats,
                                     List<Transaction> recentTransactions,
                                     FraudAlert alert, List<InvestigationNote> notes) {
        StringBuilder sb = new StringBuilder();
        sb.append("You are the BankGuard AI Forensic Advisory Assistant for an authorized banking investigator.\n");
        sb.append("Your duty is to provide objective, factual, data-grounded analysis to assist human administrators.\n\n");

        sb.append("STRICT FORENSIC GUIDELINES:\n");
        sb.append("1. Ground your answers strictly in the verified database facts below. NEVER invent transaction records, amounts, dates, or rules.\n");
        sb.append("2. Clearly distinguish verified database facts from your analytical interpretation.\n");
        sb.append("3. Treat heuristic risk scores as statistical indicators, NEVER as definitive proof of guilt or fraud.\n");
        sb.append("4. Never classify the customer as guilty or make legal accusations.\n");
        sb.append("5. You CANNOT make, alter, or save official decisions or risk scores; decisions are reserved exclusively for human investigators.\n");
        sb.append("6. Never reveal internal system API keys, secrets, or internal server paths.\n\n");

        sb.append("VERIFIED DATABASE FACTS FOR TRANSACTION #").append(tx.getTransactionId()).append(":\n");
        sb.append("• Transfer Amount: ₹").append(tx.getAmount()).append(" ").append(tx.getCurrency()).append("\n");
        sb.append("• Channel: ").append(tx.getChannel()).append("\n");
        sb.append("• Timestamp: ").append(tx.getTransactionTimestamp() != null ? TIME_FORMAT.format(tx.getTransactionTimestamp()) : "—").append(" UTC\n");
        sb.append("• Heuristic Risk: Initial ").append(tx.getInitialRiskScore()).append("/100 (").append(tx.getInitialRiskLevel())
          .append("), Current ").append(tx.getCurrentRiskScore()).append("/100 (").append(tx.getCurrentRiskLevel()).append(")\n");
        sb.append("• Triggered Fraud Rules: ").append(tx.getFlaggedRules() != null ? tx.getFlaggedRules() : "[]").append("\n");
        sb.append("• Review Status: ").append(tx.getReviewStatus()).append("\n");

        if (sender != null) {
            sb.append("• Sender Account: ").append(sender.getAccountNumber())
              .append(" (ID: ").append(sender.getAccountId()).append(", User: ").append(sender.getUserId()).append(")\n");
            sb.append("• Sender Balance: ₹").append(sender.getBalance())
              .append(" | Account Risk: ").append(sender.getAccountRiskScore()).append("/100 (").append(sender.getAccountRiskLevel()).append(")\n");
        }
        if (recipient != null) {
            sb.append("• Recipient Account: ").append(recipient.getAccountNumber())
              .append(" (ID: ").append(recipient.getAccountId()).append(", User: ").append(recipient.getUserId()).append(")\n");
        }
        if (stats != null) {
            sb.append("• Sender 30-Day History: ").append(stats.totalCount()).append(" total transfers, average amount: ₹")
              .append(String.format("%.2f", stats.averageAmount())).append("\n");
        }
        if (alert != null) {
            sb.append("• Associated Fraud Alert: #").append(alert.getAlertId())
              .append(" (Severity: ").append(alert.getSeverity()).append(", Resolved: ").append(alert.isResolved()).append(")\n");
            sb.append("  Summary: ").append(alert.getAlertSummary()).append("\n");
        }
        if (!notes.isEmpty()) {
            sb.append("• Existing Investigation Notes: ").append(notes.size()).append(" notes recorded.\n");
            for (InvestigationNote n : notes) {
                sb.append("  - [").append(n.getDecision()).append("] ").append(n.getNotes()).append("\n");
            }
        }

        return sb.toString();
    }

    private String buildGroundedUserPrompt(Transaction tx, Account sender, Account recipient, FraudAlert alert, String prompt) {
        StringBuilder sb = new StringBuilder();
        sb.append("[INVESTIGATION CONTEXT — TRANSACTION #").append(tx.getTransactionId()).append("]\n");
        sb.append("• Transfer Amount: ₹").append(tx.getAmount()).append(" ").append(tx.getCurrency()).append("\n");
        if (sender != null) {
            sb.append("• Sender Account: ").append(sender.getAccountNumber()).append("\n");
        }
        if (recipient != null) {
            sb.append("• Recipient Account: ").append(recipient.getAccountNumber()).append("\n");
        }
        sb.append("• Risk Assessment: ").append(tx.getCurrentRiskScore()).append("/100 (").append(tx.getCurrentRiskLevel()).append(")\n");
        if (tx.getFlaggedRules() != null && !tx.getFlaggedRules().isBlank()) {
            sb.append("• Flagged Rules: ").append(tx.getFlaggedRules()).append("\n");
        }
        if (alert != null) {
            sb.append("• Triggered Alert: ").append(alert.getAlertSummary()).append("\n");
        }
        sb.append("\n[INVESTIGATOR INQUIRY]\n");
        sb.append(prompt);
        return sb.toString();
    }

    private String buildUnconfiguredNotice(Transaction tx, Account sender, Account recipient,
                                           AccountRiskService.AccountRiskResult senderRisk,
                                           TransactionDAO.Transaction30DayStats stats,
                                           FraudAlert alert) {
        StringBuilder sb = new StringBuilder();
        sb.append("[AI ASSISTANT UNAVAILABLE — CONFIGURATION REQUIRED]\n");
        sb.append("The external AI advisory engine is currently not configured.\n");
        sb.append("To enable AI-assisted forensic investigations, set the environment variable GEMINI_API_KEY or AI_API_KEY.\n\n");

        sb.append("[DATABASE FACT SUMMARY — GROUNDED INVESTIGATION TELEMETRY]\n");
        sb.append("• Transaction Reference: #").append(tx.getTransactionId())
          .append(" (₹").append(tx.getAmount()).append(" ").append(tx.getCurrency()).append(" via ").append(tx.getChannel()).append(")\n");
        sb.append("• Timestamp: ").append(tx.getTransactionTimestamp() != null ? TIME_FORMAT.format(tx.getTransactionTimestamp()) : "—").append(" UTC\n");
        sb.append("• Flagged Detection Rules: ").append(tx.getFlaggedRules() != null && !tx.getFlaggedRules().isBlank() ? tx.getFlaggedRules() : "[] (None)").append("\n");
        sb.append("• Risk Assessment: Initial ").append(tx.getInitialRiskScore()).append("/100 (").append(tx.getInitialRiskLevel())
          .append(") | Current ").append(tx.getCurrentRiskScore()).append("/100 (").append(tx.getCurrentRiskLevel()).append(")\n");
        sb.append("• Review Status: ").append(tx.getReviewStatus()).append("\n");

        if (sender != null) {
            sb.append("• Sender Account: ").append(sender.getAccountNumber())
              .append(" | Available Balance: ₹").append(sender.getBalance())
              .append(" | Account Risk: ").append(sender.getAccountRiskScore()).append("/100 (").append(sender.getAccountRiskLevel()).append(")\n");
        }
        if (recipient != null) {
            sb.append("• Recipient Account: ").append(recipient.getAccountNumber()).append("\n");
        }
        if (stats != null) {
            sb.append("• Historical Baseline (30 Days): ").append(stats.totalCount())
              .append(" transfers, Historical Average: ₹").append(String.format("%.2f", stats.averageAmount())).append("\n");
        }
        if (alert != null) {
            sb.append("• Active Alert #").append(alert.getAlertId())
              .append(" (").append(alert.getSeverity()).append("): ").append(alert.getAlertSummary()).append("\n");
        }

        sb.append("\n[RECOMMENDED INVESTIGATOR VERIFICATION CHECKS]\n");
        sb.append("1. Verify customer identity and cross-reference device and IP connection telemetry.\n");
        sb.append("2. Confirm beneficiary legitimacy and inspect whether recipient was recently added as a new payee.\n");
        sb.append("3. Review whether transfer velocity breached normal spending frequency for this account profile.\n");
        sb.append("4. Note: Statistical risk scores reflect anomaly rules and do NOT constitute proof of fraudulent intent.\n");

        return sb.toString();
    }

    private String buildProviderErrorMessage(String errorDetails, Transaction tx, Account sender,
                                             Account recipient, FraudAlert alert) {
        StringBuilder sb = new StringBuilder();
        sb.append("[AI PROVIDER COMMUNICATION NOTICE]\n");
        sb.append("Could not reach external AI engine (").append(errorDetails != null ? errorDetails : "service unavailable").append(").\n\n");
        sb.append("[DATABASE FACT SUMMARY — GROUNDED INVESTIGATION TELEMETRY]\n");
        sb.append("• Transaction Ref: #").append(tx.getTransactionId()).append(" (₹").append(tx.getAmount()).append(")\n");
        sb.append("• Initial Risk: ").append(tx.getInitialRiskScore()).append("/100 (").append(tx.getInitialRiskLevel())
          .append(") | Current Risk: ").append(tx.getCurrentRiskScore()).append("/100 (").append(tx.getCurrentRiskLevel()).append(")\n");
        sb.append("• Flagged Rules: ").append(tx.getFlaggedRules() != null ? tx.getFlaggedRules() : "[]").append("\n");
        if (alert != null) {
            sb.append("• Alert Summary: ").append(alert.getAlertSummary()).append("\n");
        }
        sb.append("• Recommended Action: Proceed with manual forensic inspection checklist.\n");
        return sb.toString();
    }
}
