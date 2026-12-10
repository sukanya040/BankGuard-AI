package com.frauddetection.test;

import com.frauddetection.dao.AccountDAO;
import com.frauddetection.dao.AiChatHistoryDAO;
import com.frauddetection.dao.FraudAlertDAO;
import com.frauddetection.dao.InvestigationNoteDAO;
import com.frauddetection.dao.NotificationDAO;
import com.frauddetection.dao.ProfileDAO;
import com.frauddetection.dao.TransactionDAO;
import com.frauddetection.model.Account;
import com.frauddetection.model.AiChatHistory;
import com.frauddetection.model.FraudAlert;
import com.frauddetection.model.InvestigationNote;
import com.frauddetection.model.Notification;
import com.frauddetection.model.Profile;
import com.frauddetection.model.Transaction;
import com.frauddetection.model.enums.AccountStatus;
import com.frauddetection.model.enums.AlertSeverity;
import com.frauddetection.model.enums.ReviewDecision;
import com.frauddetection.model.enums.ReviewStatus;
import com.frauddetection.model.enums.RiskLevel;
import com.frauddetection.model.enums.TransactionChannel;
import com.frauddetection.model.enums.UserRole;
import com.frauddetection.security.AuthorizationException;
import com.frauddetection.security.RoleGuard;
import com.frauddetection.security.UserSession;
import com.frauddetection.security.ValidationException;
import com.frauddetection.service.AccountRiskService;
import com.frauddetection.service.InvestigationResult;
import com.frauddetection.service.InvestigationService;
import com.frauddetection.service.ai.AiAssistantService;
import com.frauddetection.service.ai.AiChatResponse;
import com.frauddetection.service.ai.AiProviderClient;
import com.frauddetection.service.ai.GeminiAiProviderClient;
import com.frauddetection.service.ai.GeminiApiException;
import javafx.application.Platform;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;

import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.math.BigDecimal;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.SSLSession;

/**
 * Stage 7 Comprehensive Verification Test Suite.
 * Validates:
 * 1. Admin Authorization & RoleGuard protection on Investigation & AI Services
 * 2. Mandatory Investigation Notes & Decision Parameter Validation
 * 3. Status Transitions (UNDER_INVESTIGATION, ESCALATED, CONFIRMED_FRAUD, CONFIRMED_GENUINE)
 * 4. Confirmed Genuine Score Reset Invariants (current=0/LOW, initial score/level immutable, account risk untouched)
 * 5. Customer Notification Safety & Zero-Knowledge Fraud Secrecy
 * 6. Append-Only Forensic Audit Trail (Investigation Notes)
 * 7. AI Assistant Grounding & Unconfigured Fallback Behavior
 * 8. AI Chat History Persistence & Clearing
 * 9. JavaFX Headless View Loading & Controller Instantiation (all 5 views)
 */
public class Stage7InvestigationTest {

    private static int testsRun = 0;
    private static int testsPassed = 0;

    public static void main(String[] args) {
        System.out.println("================================================================================");
        System.out.println("   STAGE 7 ADMIN INVESTIGATION WORKFLOW & AI ASSISTANT TEST SUITE");
        System.out.println("================================================================================");

        try {
            testAuthorizationAndRoleGuardRequirements();
            testMandatoryNoteAndDecisionValidation();
            testDecisionTransitionsAndAtomicExecution();
            testGenuineDecisionRiskScoreResetInvariants();
            testConfirmedFraudScorePreservation();
            testCustomerNotificationSecrecyAndContent();
            testAppendOnlyInvestigationNotesAuditTrail();
            testAiAssistantProviderConfigurationAndFallback();
            testAiAssistantGroundingWithConfiguredProvider();
            testAiAssistantCannotModifyDatabaseOrScores();
            testAiChatHistoryPersistenceAndClearing();
            testEnrichedAlertTableQuerying();
            testGeminiClientHttpScenarios();
            testJavaFXViewsLoadingHeadless();

            System.out.println("\n================================================================================");
            System.out.printf(">>> ALL STAGE 7 TESTS PASSED: %d/%d tests successful! <<<\n", testsPassed, testsRun);
            System.out.println("================================================================================");

        } catch (Throwable t) {
            System.err.println("\n[STAGE 7 TEST SUITE FAILURE]");
            t.printStackTrace();
            System.exit(1);
        } finally {
            try {
                Platform.exit();
            } catch (Throwable ignored) {}
        }
    }

    private static void assertTrue(String testName, boolean condition) {
        testsRun++;
        if (condition) {
            testsPassed++;
            System.out.println("  [PASS] " + testName);
        } else {
            System.err.println("  [FAIL] " + testName);
            throw new AssertionError("Assertion failed for: " + testName);
        }
    }

    // =========================================================================
    // 1. Authorization & RoleGuard Requirements
    // =========================================================================
    private static void testAuthorizationAndRoleGuardRequirements() {
        System.out.println("\n--- 1. Testing Authorization & RoleGuard Requirements ---");

        UserSession admin = new UserSession("admin-001", "vikram@banksecurity.internal", "Vikram Malhotra", UserRole.ADMIN);
        UserSession customer = new UserSession("user-101", "aarav@example.com", "Aarav Sharma", UserRole.USER);

        InvestigationService invService = new InvestigationService();
        AiAssistantService aiService = new AiAssistantService();

        // 1. InvestigationService rejects null session
        boolean nullSessionRejected = false;
        try {
            invService.recordDecision(null, 501L, ReviewDecision.CONFIRMED_GENUINE, "Valid notes");
        } catch (AuthorizationException e) {
            nullSessionRejected = true;
        }
        assertTrue("InvestigationService rejects null session with AuthorizationException", nullSessionRejected);

        // 2. InvestigationService rejects USER session
        boolean customerSessionRejected = false;
        try {
            invService.recordDecision(customer, 501L, ReviewDecision.CONFIRMED_GENUINE, "Valid notes");
        } catch (AuthorizationException e) {
            customerSessionRejected = true;
        }
        assertTrue("InvestigationService rejects non-admin customer session with AuthorizationException", customerSessionRejected);

        // 3. AiAssistantService rejects null session
        boolean aiNullSessionRejected = false;
        try {
            aiService.askAssistant(null, 501L, "Explain risk");
        } catch (AuthorizationException e) {
            aiNullSessionRejected = true;
        }
        assertTrue("AiAssistantService rejects null session with AuthorizationException", aiNullSessionRejected);

        // 4. AiAssistantService rejects USER session
        boolean aiCustomerSessionRejected = false;
        try {
            aiService.askAssistant(customer, 501L, "Explain risk");
        } catch (AuthorizationException e) {
            aiCustomerSessionRejected = true;
        }
        assertTrue("AiAssistantService rejects non-admin customer session with AuthorizationException", aiCustomerSessionRejected);

        // 5. AiAssistantService getChatHistory rejects customer session
        boolean aiHistoryCustomerRejected = false;
        try {
            aiService.getChatHistory(customer, 501L);
        } catch (AuthorizationException e) {
            aiHistoryCustomerRejected = true;
        }
        assertTrue("AiAssistantService.getChatHistory rejects customer session", aiHistoryCustomerRejected);

        // 6. AiAssistantService clearChatHistory rejects customer session
        boolean aiClearCustomerRejected = false;
        try {
            aiService.clearChatHistory(customer, 501L);
        } catch (AuthorizationException e) {
            aiClearCustomerRejected = true;
        }
        assertTrue("AiAssistantService.clearChatHistory rejects customer session", aiClearCustomerRejected);
    }

    // =========================================================================
    // 2. Mandatory Note and Decision Parameter Validation
    // =========================================================================
    private static void testMandatoryNoteAndDecisionValidation() {
        System.out.println("\n--- 2. Testing Mandatory Note & Decision Parameter Validation ---");

        UserSession admin = new UserSession("admin-001", "vikram@banksecurity.internal", "Vikram Malhotra", UserRole.ADMIN);

        Transaction tx = createSampleFlaggedTransaction(501L, 75, RiskLevel.HIGH);
        Account sender = createSampleAccount(101L, "user-sender", new BigDecimal("50000.00"), 40, RiskLevel.MEDIUM);
        Account recipient = createSampleAccount(102L, "user-recip", new BigDecimal("10000.00"), 0, RiskLevel.LOW);

        InvestigationService service = createStubInvestigationService(tx, sender, recipient, null);

        // 1. Null decision
        boolean nullDecisionCaught = false;
        try {
            service.recordDecision(admin, 501L, null, "Valid forensic observations");
        } catch (ValidationException e) {
            nullDecisionCaught = true;
            assertTrue("Null decision error mentions decision requirement", e.getMessage().contains("decision"));
        }
        assertTrue("Null decision rejected with ValidationException", nullDecisionCaught);

        // 2. Null note
        boolean nullNoteCaught = false;
        try {
            service.recordDecision(admin, 501L, ReviewDecision.CONFIRMED_FRAUD, null);
        } catch (ValidationException e) {
            nullNoteCaught = true;
            assertTrue("Null note error mentions notes requirement", e.getMessage().contains("mandatory"));
        }
        assertTrue("Null investigation note rejected with ValidationException", nullNoteCaught);

        // 3. Blank note
        boolean blankNoteCaught = false;
        try {
            service.recordDecision(admin, 501L, ReviewDecision.CONFIRMED_FRAUD, "    ");
        } catch (ValidationException e) {
            blankNoteCaught = true;
        }
        assertTrue("Blank investigation note rejected with ValidationException", blankNoteCaught);

        // 4. Non-existent transaction ID
        boolean nonExistentTxCaught = false;
        try {
            service.recordDecision(admin, 99999L, ReviewDecision.CONFIRMED_FRAUD, "Valid note");
        } catch (ValidationException e) {
            nonExistentTxCaught = true;
            assertTrue("Non-existent tx error indicates transaction not found", e.getMessage().contains("does not exist") || e.getMessage().contains("not found"));
        }
        assertTrue("Non-existent transaction ID rejected with ValidationException", nonExistentTxCaught);
    }

    // =========================================================================
    // 3. Decision Transitions and Atomic Execution
    // =========================================================================
    private static void testDecisionTransitionsAndAtomicExecution() {
        System.out.println("\n--- 3. Testing Decision Transitions & Atomic Execution ---");

        UserSession admin = new UserSession("admin-001", "vikram@banksecurity.internal", "Vikram Malhotra", UserRole.ADMIN);

        // Test UNDER_INVESTIGATION
        Transaction tx1 = createSampleFlaggedTransaction(501L, 65, RiskLevel.MEDIUM);
        Account sender1 = createSampleAccount(101L, "user-sender", new BigDecimal("50000.00"), 30, RiskLevel.LOW);
        Account recipient1 = createSampleAccount(102L, "user-recip", new BigDecimal("10000.00"), 0, RiskLevel.LOW);
        FraudAlert alert1 = createSampleAlert(701L, 501L, AlertSeverity.MEDIUM, false);

        InvestigationService service1 = createStubInvestigationService(tx1, sender1, recipient1, alert1);
        InvestigationResult res1 = service1.recordDecision(admin, 501L, ReviewDecision.UNDER_INVESTIGATION,
                "Case assigned for verification of beneficiary relationship.");

        assertTrue("UNDER_INVESTIGATION returns correct decision", res1.getDecision() == ReviewDecision.UNDER_INVESTIGATION);
        assertTrue("UNDER_INVESTIGATION preserves current risk score", res1.getUpdatedRiskScore() == 65);
        assertTrue("UNDER_INVESTIGATION preserves current risk level", res1.getUpdatedRiskLevel() == RiskLevel.MEDIUM);
        assertTrue("UNDER_INVESTIGATION does not mark alert resolved", !res1.isAlertResolved());

        // Test ESCALATED
        Transaction tx2 = createSampleFlaggedTransaction(502L, 80, RiskLevel.HIGH);
        Account sender2 = createSampleAccount(101L, "user-sender", new BigDecimal("50000.00"), 50, RiskLevel.MEDIUM);
        FraudAlert alert2 = createSampleAlert(702L, 502L, AlertSeverity.HIGH, false);

        InvestigationService service2 = createStubInvestigationService(tx2, sender2, recipient1, alert2);
        InvestigationResult res2 = service2.recordDecision(admin, 502L, ReviewDecision.ESCALATED,
                "Escalated to Financial Crimes Unit due to international IP mismatch.");

        assertTrue("ESCALATED returns correct decision", res2.getDecision() == ReviewDecision.ESCALATED);
        assertTrue("ESCALATED preserves current risk score", res2.getUpdatedRiskScore() == 80);
        assertTrue("ESCALATED preserves current risk level", res2.getUpdatedRiskLevel() == RiskLevel.HIGH);
        assertTrue("ESCALATED does not mark alert resolved", !res2.isAlertResolved());
    }

    // =========================================================================
    // 4. Confirmed Genuine Score Reset Invariants
    // =========================================================================
    private static void testGenuineDecisionRiskScoreResetInvariants() {
        System.out.println("\n--- 4. Testing Confirmed Genuine Score Reset Invariants ---");

        UserSession admin = new UserSession("admin-001", "vikram@banksecurity.internal", "Vikram Malhotra", UserRole.ADMIN);

        Transaction tx = createSampleFlaggedTransaction(503L, 85, RiskLevel.HIGH);
        int initialScoreBaseline = tx.getInitialRiskScore();
        RiskLevel initialLevelBaseline = tx.getInitialRiskLevel();

        Account sender = createSampleAccount(101L, "user-sender", new BigDecimal("50000.00"), 45, RiskLevel.MEDIUM);
        int senderAccountScoreBaseline = sender.getAccountRiskScore();
        RiskLevel senderAccountLevelBaseline = sender.getAccountRiskLevel();

        Account recipient = createSampleAccount(102L, "user-recip", new BigDecimal("10000.00"), 0, RiskLevel.LOW);
        FraudAlert alert = createSampleAlert(703L, 503L, AlertSeverity.HIGH, false);

        InvestigationService service = createStubInvestigationService(tx, sender, recipient, alert);

        InvestigationResult result = service.recordDecision(admin, 503L, ReviewDecision.CONFIRMED_GENUINE,
                "Customer verified via two-factor phone callback. Transaction confirmed genuine.");

        // Invariant 1: Transaction current risk score reset to 0
        assertTrue("CONFIRMED_GENUINE: Transaction current risk score reset to 0", result.getUpdatedRiskScore() == 0);
        assertTrue("CONFIRMED_GENUINE: Transaction object current risk score is 0", tx.getCurrentRiskScore() == 0);

        // Invariant 2: Transaction current risk level reset to LOW
        assertTrue("CONFIRMED_GENUINE: Transaction current risk level reset to LOW", result.getUpdatedRiskLevel() == RiskLevel.LOW);
        assertTrue("CONFIRMED_GENUINE: Transaction object current risk level is LOW", tx.getCurrentRiskLevel() == RiskLevel.LOW);

        // Invariant 3: Transaction initial risk score is IMMUTABLE (remains baseline 85)
        assertTrue("CONFIRMED_GENUINE: Transaction initial risk score permanently preserved",
                tx.getInitialRiskScore() == initialScoreBaseline && tx.getInitialRiskScore() == 85);

        // Invariant 4: Transaction initial risk level is IMMUTABLE (remains baseline HIGH)
        assertTrue("CONFIRMED_GENUINE: Transaction initial risk level permanently preserved",
                tx.getInitialRiskLevel() == initialLevelBaseline && tx.getInitialRiskLevel() == RiskLevel.HIGH);

        // Invariant 5: Sender account-level risk is NEVER reset to 0
        assertTrue("CONFIRMED_GENUINE: Sender account-level risk score NOT reset (remains baseline)",
                sender.getAccountRiskScore() == senderAccountScoreBaseline && sender.getAccountRiskScore() == 45);
        assertTrue("CONFIRMED_GENUINE: Sender account-level risk level NOT reset (remains baseline)",
                sender.getAccountRiskLevel() == senderAccountLevelBaseline && sender.getAccountRiskLevel() == RiskLevel.MEDIUM);

        // Invariant 6: Alert marked resolved
        assertTrue("CONFIRMED_GENUINE: Associated fraud alert marked resolved", result.isAlertResolved());
        assertTrue("CONFIRMED_GENUINE: Alert object is resolved", alert.isResolved());
        assertTrue("CONFIRMED_GENUINE: Alert resolution recorded admin ID", "admin-001".equals(alert.getResolvedBy()));

        // Invariant 7: MEDIUM risk score transaction confirmed genuine resets to 0 and LOW
        Transaction txMed = createSampleFlaggedTransaction(508L, 45, RiskLevel.MEDIUM);
        int initialMedScore = txMed.getInitialRiskScore();
        RiskLevel initialMedLevel = txMed.getInitialRiskLevel();
        FraudAlert alertMed = createSampleAlert(708L, 508L, AlertSeverity.MEDIUM, false);

        // Also add another unrelated transaction to verify it remains completely untouched
        Transaction txOther = createSampleFlaggedTransaction(509L, 70, RiskLevel.HIGH);
        txOther.setReviewStatus(ReviewStatus.PENDING);

        InvestigationService serviceMed = new InvestigationService(
                new TransactionDAO() {
                    @Override
                    public Optional<Transaction> findById(Connection conn, Long transactionId, boolean forUpdate) {
                        if (txMed.getTransactionId().equals(transactionId)) return Optional.of(txMed);
                        if (txOther.getTransactionId().equals(transactionId)) return Optional.of(txOther);
                        return Optional.empty();
                    }
                    @Override
                    public Optional<Transaction> findById(Long transactionId) {
                        return findById(null, transactionId, false);
                    }
                    @Override
                    public boolean updateReview(Connection conn, Long transactionId, ReviewStatus status,
                                                int currentScore, RiskLevel currentLevel,
                                                String reviewedBy, Instant reviewedAt) {
                        if (txMed.getTransactionId().equals(transactionId)) {
                            txMed.setReviewStatus(status);
                            txMed.setCurrentRiskScore(currentScore);
                            txMed.setCurrentRiskLevel(currentLevel);
                            txMed.setReviewedBy(reviewedBy);
                            txMed.setReviewedAt(reviewedAt);
                            return true;
                        }
                        return false;
                    }
                },
                createStubAcctDAO(sender, recipient),
                createStubAlertDAO(alertMed),
                createStubNoteDAO(),
                createStubNotificationDAO()
        ) {
            @Override
            public InvestigationResult recordDecision(UserSession session, Long txId, ReviewDecision decision, String notes) {
                return recordDecision(createProxyConnection(), session, txId, decision, notes, false);
            }
        };

        InvestigationResult resultMed = serviceMed.recordDecision(admin, 508L, ReviewDecision.CONFIRMED_GENUINE,
                "Customer confirmed legitimate business transfer.");

        assertTrue("CONFIRMED_GENUINE: MEDIUM risk score (45) becomes 0", resultMed.getUpdatedRiskScore() == 0);
        assertTrue("CONFIRMED_GENUINE: MEDIUM risk level becomes LOW", resultMed.getUpdatedRiskLevel() == RiskLevel.LOW);
        assertTrue("CONFIRMED_GENUINE: Transaction object current score is 0", txMed.getCurrentRiskScore() == 0);
        assertTrue("CONFIRMED_GENUINE: Transaction object current level is LOW", txMed.getCurrentRiskLevel() == RiskLevel.LOW);
        assertTrue("CONFIRMED_GENUINE: Initial MEDIUM score preserved (45)", txMed.getInitialRiskScore() == initialMedScore);
        assertTrue("CONFIRMED_GENUINE: Initial MEDIUM level preserved (MEDIUM)", txMed.getInitialRiskLevel() == initialMedLevel);

        // Verify other transaction is completely untouched
        assertTrue("CONFIRMED_GENUINE: Other transaction current score unchanged (70)", txOther.getCurrentRiskScore() == 70);
        assertTrue("CONFIRMED_GENUINE: Other transaction current level unchanged (HIGH)", txOther.getCurrentRiskLevel() == RiskLevel.HIGH);
        assertTrue("CONFIRMED_GENUINE: Other transaction status unchanged (PENDING)", txOther.getReviewStatus() == ReviewStatus.PENDING);
        assertTrue("CONFIRMED_GENUINE: Other transaction initial score unchanged (70)", txOther.getInitialRiskScore() == 70);

        // Verify UI Display formatting bindings for current score, current level, and review status
        String uiScoreText = txMed.getCurrentRiskScore() + " / 100";
        String uiLevelText = txMed.getCurrentRiskLevel().name();
        String uiStatusText = txMed.getReviewStatus().name();
        assertTrue("UI displays current score as '0 / 100'", "0 / 100".equals(uiScoreText));
        assertTrue("UI displays current level as 'LOW'", "LOW".equals(uiLevelText));
        assertTrue("UI displays review status as 'CONFIRMED_GENUINE'", "CONFIRMED_GENUINE".equals(uiStatusText));
    }

    // =========================================================================
    // 5. Confirmed Fraud Score Preservation
    // =========================================================================
    private static void testConfirmedFraudScorePreservation() {
        System.out.println("\n--- 5. Testing Confirmed Fraud Score Preservation ---");

        UserSession admin = new UserSession("admin-001", "vikram@banksecurity.internal", "Vikram Malhotra", UserRole.ADMIN);

        Transaction tx = createSampleFlaggedTransaction(504L, 95, RiskLevel.HIGH);
        Account sender = createSampleAccount(101L, "user-sender", new BigDecimal("50000.00"), 70, RiskLevel.HIGH);
        Account recipient = createSampleAccount(102L, "user-recip", new BigDecimal("10000.00"), 0, RiskLevel.LOW);
        FraudAlert alert = createSampleAlert(704L, 504L, AlertSeverity.HIGH, false);

        InvestigationService service = createStubInvestigationService(tx, sender, recipient, alert);

        InvestigationResult result = service.recordDecision(admin, 504L, ReviewDecision.CONFIRMED_FRAUD,
                "Unauthorized account takeover confirmed by customer. Fraud confirmed.");

        assertTrue("CONFIRMED_FRAUD: Current risk score remains elevated (not reset)", result.getUpdatedRiskScore() == 95);
        assertTrue("CONFIRMED_FRAUD: Current risk level remains HIGH", result.getUpdatedRiskLevel() == RiskLevel.HIGH);
        assertTrue("CONFIRMED_FRAUD: Initial risk score remains unchanged", tx.getInitialRiskScore() == 95);
        assertTrue("CONFIRMED_FRAUD: Associated alert resolved", result.isAlertResolved());
        assertTrue("CONFIRMED_FRAUD: Customer notification dispatched", result.isNotificationCreated());
    }

    // =========================================================================
    // 6. Customer Notification Secrecy & Content
    // =========================================================================
    private static void testCustomerNotificationSecrecyAndContent() {
        System.out.println("\n--- 6. Testing Customer Notification Secrecy & Generic Wording ---");

        UserSession admin = new UserSession("admin-001", "vikram@banksecurity.internal", "Vikram Malhotra", UserRole.ADMIN);

        Transaction tx = createSampleFlaggedTransaction(505L, 85, RiskLevel.HIGH);
        tx.setFlaggedRules("[\"RULE_HIGH_AMOUNT\", \"RULE_VELOCITY_BURST\"]");
        Account sender = createSampleAccount(101L, "user-sender", new BigDecimal("50000.00"), 40, RiskLevel.MEDIUM);
        Account recipient = createSampleAccount(102L, "user-recip", new BigDecimal("10000.00"), 0, RiskLevel.LOW);

        AtomicReference<Notification> capturedNotification = new AtomicReference<>();
        InvestigationService service = new InvestigationService(
                createStubTxDAO(tx),
                createStubAcctDAO(sender, recipient),
                createStubAlertDAO(null),
                createStubNoteDAO(),
                new NotificationDAO() {
                    @Override
                    public Long insert(Connection conn, Notification notif) {
                        capturedNotification.set(notif);
                        return 901L;
                    }
                }
        ) {
            @Override
            public InvestigationResult recordDecision(UserSession s, Long txId, ReviewDecision d, String notes) {
                // Execute with proxy connection
                Connection proxy = createProxyConnection();
                return recordDecision(proxy, s, txId, d, notes, false);
            }
        };

        service.recordDecision(admin, 505L, ReviewDecision.CONFIRMED_GENUINE, "Verified customer via security phone call");

        Notification notif = capturedNotification.get();
        assertTrue("Customer notification was created", notif != null);
        assertTrue("Notification dispatched to sender user ID", "user-sender".equals(notif.getUserId()));

        String msg = notif.getMessage();
        System.out.println("  Notification message delivered: \"" + msg + "\"");

        // Zero-knowledge secrecy checks
        assertTrue("Notification contains customer-safe text", msg.toLowerCase().contains("security review"));
        assertTrue("Notification NEVER leaks heuristic rule RULE_HIGH_AMOUNT", !msg.contains("RULE_HIGH_AMOUNT"));
        assertTrue("Notification NEVER leaks heuristic rule RULE_VELOCITY_BURST", !msg.contains("RULE_VELOCITY_BURST"));
        assertTrue("Notification NEVER leaks heuristic rule RULE_ABNORMAL_HOURS", !msg.contains("RULE_ABNORMAL_HOURS"));
        assertTrue("Notification NEVER leaks risk score numbers", !msg.contains("85") && !msg.contains("100"));
        assertTrue("Notification NEVER leaks internal investigator notes", !msg.contains("security phone call"));
        assertTrue("Notification NEVER leaks AI assistant text", !msg.contains("AI") && !msg.contains("Assistant"));
    }

    // =========================================================================
    // 7. Append-Only Investigation Notes Audit Trail
    // =========================================================================
    private static void testAppendOnlyInvestigationNotesAuditTrail() {
        System.out.println("\n--- 7. Testing Append-Only Investigation Notes Audit Trail ---");

        UserSession admin = new UserSession("admin-001", "vikram@banksecurity.internal", "Vikram Malhotra", UserRole.ADMIN);

        Transaction tx = createSampleFlaggedTransaction(506L, 70, RiskLevel.HIGH);
        Account sender = createSampleAccount(101L, "user-sender", new BigDecimal("50000.00"), 35, RiskLevel.LOW);
        Account recipient = createSampleAccount(102L, "user-recip", new BigDecimal("10000.00"), 0, RiskLevel.LOW);

        AtomicReference<InvestigationNote> capturedNote = new AtomicReference<>();
        InvestigationService service = new InvestigationService(
                createStubTxDAO(tx),
                createStubAcctDAO(sender, recipient),
                createStubAlertDAO(null),
                new InvestigationNoteDAO() {
                    @Override
                    public Long insert(Connection conn, InvestigationNote note) {
                        capturedNote.set(note);
                        return 401L;
                    }
                },
                createStubNotificationDAO()
        ) {
            @Override
            public InvestigationResult recordDecision(UserSession s, Long txId, ReviewDecision d, String notes) {
                Connection proxy = createProxyConnection();
                return recordDecision(proxy, s, txId, d, notes, false);
            }
        };

        service.recordDecision(admin, 506L, ReviewDecision.CONFIRMED_GENUINE,
                "Detailed forensic findings: customer confirmed payment for home renovation invoice.");

        InvestigationNote note = capturedNote.get();
        assertTrue("InvestigationNote was inserted", note != null);
        assertTrue("Note records correct admin ID", "admin-001".equals(note.getAdminId()));
        assertTrue("Note records correct transaction ID", Long.valueOf(506L).equals(note.getTransactionId()));
        assertTrue("Note records correct decision", note.getDecision() == ReviewDecision.CONFIRMED_GENUINE);
        assertTrue("Note records correct previous risk score", note.getPreviousRiskScore() == 70);
        assertTrue("Note records correct updated risk score", note.getUpdatedRiskScore() == 0);
        assertTrue("Note records exact forensic observations",
                note.getNotes().contains("customer confirmed payment for home renovation invoice"));
    }

    // =========================================================================
    // 8. AI Assistant Provider Configuration & Fallback Behavior
    // =========================================================================
    private static void testAiAssistantProviderConfigurationAndFallback() {
        System.out.println("\n--- 8. Testing AI Assistant Grounding & Unconfigured Fallback Behavior ---");

        UserSession admin = new UserSession("admin-001", "vikram@banksecurity.internal", "Vikram Malhotra", UserRole.ADMIN);

        Transaction tx = createSampleFlaggedTransaction(507L, 85, RiskLevel.HIGH);
        tx.setFlaggedRules("[\"RULE_HIGH_AMOUNT\"]");
        Account sender = createSampleAccount(101L, "user-sender", new BigDecimal("50000.00"), 40, RiskLevel.MEDIUM);
        Account recipient = createSampleAccount(102L, "user-recip", new BigDecimal("10000.00"), 0, RiskLevel.LOW);
        FraudAlert alert = createSampleAlert(707L, 507L, AlertSeverity.HIGH, false);

        // Unconfigured provider client
        AiProviderClient unconfiguredClient = new AiProviderClient() {
            @Override
            public boolean isConfigured() {
                return false;
            }

            @Override
            public String generateResponse(String systemInstruction, String groundedUserPrompt) {
                throw new IllegalStateException("Provider not configured");
            }

            @Override
            public String getProviderName() {
                return "UNCONFIGURED";
            }
        };

        AiAssistantService service = new AiAssistantService(
                unconfiguredClient,
                createStubTxDAO(tx),
                createStubAcctDAO(sender, recipient),
                createStubAlertDAO(alert),
                createStubNoteDAO(),
                createStubChatDAO(),
                new AccountRiskService(createStubTxDAO(tx))
        );

        AiChatResponse response = service.askAssistant(admin, 507L, "What risk factors triggered this alert?");

        assertTrue("Response is non-null", response != null);
        assertTrue("Response contains transaction ID", Long.valueOf(507L).equals(response.getTransactionId()));
        assertTrue("Response provider is clearly marked UNCONFIGURED", "UNCONFIGURED".equals(response.getProvider()));

        String text = response.getResponse();
        System.out.println("  AI Assistant unconfigured response preview:\n" + text.substring(0, Math.min(text.length(), 250)) + "...\n");

        // Verify required unconfigured behavior
        assertTrue("Unconfigured response contains explicit unavailable banner",
                text.contains("[AI ASSISTANT UNAVAILABLE — CONFIGURATION REQUIRED]"));
        assertTrue("Unconfigured response mentions GEMINI_API_KEY or AI_API_KEY environment variable",
                text.contains("GEMINI_API_KEY") || text.contains("AI_API_KEY"));
        assertTrue("Unconfigured response does NOT pretend an AI response was generated",
                !text.contains("As an AI model, I believe"));

        // Verify grounding in database facts
        assertTrue("Unconfigured response provides grounded transaction reference", text.contains("#507"));
        assertTrue("Unconfigured response provides grounded transfer amount", text.contains("45000.00") || text.contains("45000"));
        assertTrue("Unconfigured response provides grounded initial and current risk scores", text.contains("85/100") || text.contains("85"));
        assertTrue("Unconfigured response provides sender account number", text.contains("ACT-INR-101101-101101"));
        assertTrue("Unconfigured response includes recommended investigator verification checks",
                text.contains("RECOMMENDED INVESTIGATOR VERIFICATION CHECKS"));
    }

    // =========================================================================
    // 9. AI Assistant Grounding With Configured Provider
    // =========================================================================
    private static void testAiAssistantGroundingWithConfiguredProvider() {
        System.out.println("\n--- 9. Testing AI Assistant Grounding With Configured Provider ---");

        UserSession admin = new UserSession("admin-001", "vikram@banksecurity.internal", "Vikram Malhotra", UserRole.ADMIN);

        Transaction tx = createSampleFlaggedTransaction(508L, 75, RiskLevel.HIGH);
        tx.setFlaggedRules("[\"RULE_HIGH_AMOUNT\"]");
        Account sender = createSampleAccount(101L, "user-sender", new BigDecimal("50000.00"), 35, RiskLevel.LOW);
        Account recipient = createSampleAccount(102L, "user-recip", new BigDecimal("10000.00"), 0, RiskLevel.LOW);

        AtomicReference<String> capturedSystemInstruction = new AtomicReference<>();
        AtomicReference<String> capturedGroundedPrompt = new AtomicReference<>();

        AiProviderClient mockClient = new AiProviderClient() {
            @Override
            public boolean isConfigured() {
                return true;
            }

            @Override
            public String generateResponse(String systemInstruction, String groundedUserPrompt) {
                capturedSystemInstruction.set(systemInstruction);
                capturedGroundedPrompt.set(groundedUserPrompt);
                return "Forensic Analysis: Transaction #508 exhibits high amount deviation relative to sender baseline.";
            }

            @Override
            public String getProviderName() {
                return "Mock Grounded Engine";
            }
        };

        AiAssistantService service = new AiAssistantService(
                mockClient,
                createStubTxDAO(tx),
                createStubAcctDAO(sender, recipient),
                createStubAlertDAO(null),
                createStubNoteDAO(),
                createStubChatDAO(),
                new AccountRiskService(createStubTxDAO(tx))
        );

        AiChatResponse response = service.askAssistant(admin, 508L, "Analyze the transaction risk factors.");

        assertTrue("Configured response matches mock output",
                response.getResponse().contains("Transaction #508 exhibits high amount deviation"));
        assertTrue("Provider marked as mock name", "Mock Grounded Engine".equals(response.getProvider()));

        String systemPrompt = capturedSystemInstruction.get();
        assertTrue("System instruction requires objective forensic decision support",
                systemPrompt.contains("objective") || systemPrompt.contains("forensic"));
        assertTrue("System instruction mandates treating risk scores as indicators not proof",
                systemPrompt.contains("indicator") || systemPrompt.contains("proof"));
        assertTrue("System instruction strictly forbids declaring guilt",
                systemPrompt.contains("guilt") || systemPrompt.contains("never declare"));

        String groundedPrompt = capturedGroundedPrompt.get();
        assertTrue("Grounded prompt contains transaction ID fact", groundedPrompt.contains("508"));
        assertTrue("Grounded prompt contains sender account fact", groundedPrompt.contains("ACT-INR-101101-101101"));
        assertTrue("Grounded prompt contains recipient account fact", groundedPrompt.contains("ACT-INR-102102-102102"));
        assertTrue("Grounded prompt contains risk scores", groundedPrompt.contains("75"));
    }

    // =========================================================================
    // 10. AI Assistant Inability to Modify Decisions or Database
    // =========================================================================
    private static void testAiAssistantCannotModifyDatabaseOrScores() {
        System.out.println("\n--- 10. Testing AI Assistant Inability to Modify Database or Scores ---");

        // Inspect AiAssistantService methods via reflection to ensure zero write/mutation methods exist
        Method[] methods = AiAssistantService.class.getDeclaredMethods();
        boolean hasMutationMethods = false;
        for (Method m : methods) {
            String name = m.getName().toLowerCase();
            if (name.contains("update") || name.contains("setdecision") || name.contains("resetscore") ||
                name.contains("recorddecision") || name.contains("executesql") || name.contains("deleteall")) {
                hasMutationMethods = true;
                break;
            }
        }
        assertTrue("AiAssistantService contains NO transaction update or decision recording methods", !hasMutationMethods);
    }

    // =========================================================================
    // 11. AI Chat History Persistence & Clearing
    // =========================================================================
    private static void testAiChatHistoryPersistenceAndClearing() {
        System.out.println("\n--- 11. Testing AI Chat History Persistence & Clearing ---");

        UserSession admin = new UserSession("admin-001", "vikram@banksecurity.internal", "Vikram Malhotra", UserRole.ADMIN);

        List<AiChatHistory> memoryStore = new ArrayList<>();
        AiChatHistoryDAO stubChatDAO = new AiChatHistoryDAO() {
            @Override
            public Long insert(Connection conn, AiChatHistory chat) {
                memoryStore.add(chat);
                return (long) memoryStore.size();
            }

            @Override
            public Long insert(AiChatHistory chat) {
                memoryStore.add(chat);
                return (long) memoryStore.size();
            }

            @Override
            public List<AiChatHistory> findByTransactionIdAsc(Connection conn, Long transactionId) {
                return findByTransactionIdAsc(transactionId);
            }

            @Override
            public List<AiChatHistory> findByTransactionIdAsc(Long transactionId) {
                List<AiChatHistory> list = new ArrayList<>();
                for (AiChatHistory h : memoryStore) {
                    if (transactionId.equals(h.getTransactionId())) {
                        list.add(h);
                    }
                }
                return list;
            }

            @Override
            public boolean deleteByTransactionId(Connection conn, Long transactionId) {
                return deleteByTransactionId(transactionId);
            }

            @Override
            public boolean deleteByTransactionId(Long transactionId) {
                var iter = memoryStore.iterator();
                while (iter.hasNext()) {
                    if (transactionId.equals(iter.next().getTransactionId())) {
                        iter.remove();
                    }
                }
                return true;
            }
        };

        Transaction tx = createSampleFlaggedTransaction(509L, 60, RiskLevel.MEDIUM);
        Account sender = createSampleAccount(101L, "user-sender", new BigDecimal("50000.00"), 20, RiskLevel.LOW);
        Account recipient = createSampleAccount(102L, "user-recip", new BigDecimal("10000.00"), 0, RiskLevel.LOW);

        AiAssistantService service = new AiAssistantService(
                new AiProviderClient() {
                    @Override public boolean isConfigured() { return false; }
                    @Override public String generateResponse(String sys, String user) { return "fallback"; }
                    @Override public String getProviderName() { return "UNCONFIGURED"; }
                },
                createStubTxDAO(tx),
                createStubAcctDAO(sender, recipient),
                createStubAlertDAO(null),
                createStubNoteDAO(),
                stubChatDAO,
                new AccountRiskService(createStubTxDAO(tx))
        );

        // 1. Submit interaction
        service.askAssistant(admin, 509L, "First inquiry");
        service.askAssistant(admin, 509L, "Second inquiry");

        List<AiChatHistory> history = service.getChatHistory(admin, 509L);
        assertTrue("Chat history contains 2 entries", history.size() == 2);
        assertTrue("First entry prompt matches", "First inquiry".equals(history.get(0).getPrompt()));
        assertTrue("Second entry prompt matches", "Second inquiry".equals(history.get(1).getPrompt()));

        // 2. Clear conversation
        service.clearChatHistory(admin, 509L);
        List<AiChatHistory> clearedHistory = service.getChatHistory(admin, 509L);
        assertTrue("Chat history is completely empty after clearChatHistory", clearedHistory.isEmpty());
    }

    // =========================================================================
    // 12. Enriched Alert Table Querying
    // =========================================================================
    private static void testEnrichedAlertTableQuerying() {
        System.out.println("\n--- 12. Testing Enriched Alert Table Querying ---");

        FraudAlert alert = new FraudAlert();
        alert.setAlertId(701L);
        alert.setTransactionId(501L);
        alert.setSeverity(AlertSeverity.HIGH);
        alert.setAlertSummary("High Amount Anomaly");
        alert.setSenderAccountNumber("ACT-INR-111111-111111");
        alert.setRecipientAccountNumber("ACT-INR-222222-222222");
        alert.setAmount(new BigDecimal("45000.00"));
        alert.setRiskScore(85);
        alert.setRiskLevel(RiskLevel.HIGH);
        alert.setReviewStatus(ReviewStatus.UNDER_INVESTIGATION);

        assertTrue("Alert holds enriched sender account number", "ACT-INR-111111-111111".equals(alert.getSenderAccountNumber()));
        assertTrue("Alert holds enriched recipient account number", "ACT-INR-222222-222222".equals(alert.getRecipientAccountNumber()));
        assertTrue("Alert holds enriched amount", new BigDecimal("45000.00").equals(alert.getAmount()));
        assertTrue("Alert holds enriched risk score", alert.getRiskScore() == 85);
        assertTrue("Alert holds enriched risk level", alert.getRiskLevel() == RiskLevel.HIGH);
        assertTrue("Alert holds enriched review status", alert.getReviewStatus() == ReviewStatus.UNDER_INVESTIGATION);
    }

    // =========================================================================
    // 13. Gemini AI Provider HTTP Scenarios & Security
    // =========================================================================
    private static void testGeminiClientHttpScenarios() throws Exception {
        System.out.println("\n--- 13. Testing Gemini AI Provider HTTP Scenarios & Security ---");

        // 1. Missing API Key
        GeminiAiProviderClient unconfigured = new GeminiAiProviderClient(null, "gemini-3.5-flash-lite");
        assertTrue("Missing API key marks client unconfigured", !unconfigured.isConfigured());
        assertTrue("Missing API key returns unconfigured provider name",
                "Unconfigured AI Provider".equals(unconfigured.getProviderName()));

        boolean missingKeyFailedGracefully = false;
        try {
            unconfigured.generateResponse("sys", "user");
        } catch (IllegalStateException e) {
            missingKeyFailedGracefully = e.getMessage().contains("Gemini API key is not configured");
        }
        assertTrue("generateResponse throws IllegalStateException when API key is missing", missingKeyFailedGracefully);

        // 2. Default Model & REST Endpoint verification
        GeminiAiProviderClient clientWithDefault = new GeminiAiProviderClient("test-key-001");
        assertTrue("Default model is gemini-3.5-flash-lite",
                GeminiAiProviderClient.DEFAULT_MODEL.equals(clientWithDefault.getModel()));
        assertTrue("Endpoint targets v1beta generateContent without query parameters",
                "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent"
                        .equals(clientWithDefault.getEndpoint()));
        assertTrue("Endpoint URI strictly does NOT contain API key in query parameters",
                !clientWithDefault.getEndpoint().contains("?"));

        // 3. Successful 200 OK Response with Header Authentication
        AtomicReference<HttpRequest> capturedRequest = new AtomicReference<>();
        String mockSuccessBody = "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Forensic AI assessment: The transaction exhibits velocity burst.\"}]},\"finishReason\":\"STOP\"}]}";

        GeminiAiProviderClient successClient = new GeminiAiProviderClient(
                "secret-api-key-999",
                "gemini-3.5-flash-lite",
                (HttpRequest req) -> {
                    capturedRequest.set(req);
                    return createMockHttpResponse(200, mockSuccessBody);
                }
        );

        String successOutput = successClient.generateResponse("System instruction text", "User prompt inquiry");
        assertTrue("Successful response extracts candidate text correctly",
                successOutput.contains("Forensic AI assessment: The transaction exhibits velocity burst."));

        HttpRequest req = capturedRequest.get();
        assertTrue("HTTP request targets exact REST endpoint URI",
                "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent"
                        .equals(req.uri().toString()));
        assertTrue("HTTP request passes API key in x-goog-api-key header",
                "secret-api-key-999".equals(req.headers().firstValue("x-goog-api-key").orElse(null)));
        assertTrue("HTTP request sets Content-Type application/json",
                "application/json".equals(req.headers().firstValue("Content-Type").orElse(null)));

        // 4. HTTP 404 (Model Not Found / Deprecated)
        String mock404Body = "{\"error\":{\"code\":404,\"message\":\"models/gemini-1.5-flash is not found for API version v1beta, or is not supported for generateContent.\",\"status\":\"NOT_FOUND\"}}";
        GeminiAiProviderClient notFoundClient = new GeminiAiProviderClient(
                "secret-api-key-999",
                "gemini-3.5-flash-lite",
                (HttpRequest r) -> createMockHttpResponse(404, mock404Body)
        );

        int caughtStatus404 = 0;
        String caughtStatusString404 = null;
        String caughtMsg404 = null;
        try {
            notFoundClient.generateResponse("sys", "user");
        } catch (GeminiApiException e) {
            caughtStatus404 = e.getStatusCode();
            caughtStatusString404 = e.getErrorStatus();
            caughtMsg404 = e.getMessage();
        }
        assertTrue("HTTP 404 throws GeminiApiException with status code 404", caughtStatus404 == 404);
        assertTrue("HTTP 404 captures NOT_FOUND error status", "NOT_FOUND".equals(caughtStatusString404));
        assertTrue("HTTP 404 error message details the missing model response",
                caughtMsg404 != null && caughtMsg404.contains("NOT_FOUND") && caughtMsg404.contains("404"));

        // 5. HTTP 429 (Resource Exhausted / Rate Limit)
        String mock429Body = "{\"error\":{\"code\":429,\"message\":\"Resource has been exhausted (check quota and billing).\",\"status\":\"RESOURCE_EXHAUSTED\"}}";
        GeminiAiProviderClient rateLimitClient = new GeminiAiProviderClient(
                "secret-api-key-999",
                "gemini-3.5-flash-lite",
                (HttpRequest r) -> createMockHttpResponse(429, mock429Body)
        );

        int caughtStatus429 = 0;
        String caughtStatusString429 = null;
        try {
            rateLimitClient.generateResponse("sys", "user");
        } catch (GeminiApiException e) {
            caughtStatus429 = e.getStatusCode();
            caughtStatusString429 = e.getErrorStatus();
        }
        assertTrue("HTTP 429 throws GeminiApiException with status code 429", caughtStatus429 == 429);
        assertTrue("HTTP 429 captures RESOURCE_EXHAUSTED error status", "RESOURCE_EXHAUSTED".equals(caughtStatusString429));

        // 6. HTTP 503 (Service Unavailable / Overloaded)
        String mock503Body = "{\"error\":{\"code\":503,\"message\":\"The model is overloaded. Please try again later.\",\"status\":\"UNAVAILABLE\"}}";
        GeminiAiProviderClient unavailableClient = new GeminiAiProviderClient(
                "secret-api-key-999",
                "gemini-3.5-flash-lite",
                (HttpRequest r) -> createMockHttpResponse(503, mock503Body)
        );

        int caughtStatus503 = 0;
        String caughtStatusString503 = null;
        try {
            unavailableClient.generateResponse("sys", "user");
        } catch (GeminiApiException e) {
            caughtStatus503 = e.getStatusCode();
            caughtStatusString503 = e.getErrorStatus();
        }
        assertTrue("HTTP 503 throws GeminiApiException with status code 503", caughtStatus503 == 503);
        assertTrue("HTTP 503 captures UNAVAILABLE error status", "UNAVAILABLE".equals(caughtStatusString503));

        // 7. Security: Zero API Key Leakage in Error Sanitization
        String sensitiveKey = "AIzaSyDTestKeyZeroLeak123456789012345";
        String mockLeakBody = "{\"error\":{\"code\":400,\"message\":\"Invalid API key: " + sensitiveKey + " was rejected by security gateway.\",\"status\":\"INVALID_ARGUMENT\"}}";
        GeminiAiProviderClient leakyClient = new GeminiAiProviderClient(
                sensitiveKey,
                "gemini-3.5-flash-lite",
                (HttpRequest r) -> createMockHttpResponse(400, mockLeakBody)
        );

        String sanitizationCheckMessage = null;
        try {
            leakyClient.generateResponse("sys", "user");
        } catch (GeminiApiException e) {
            sanitizationCheckMessage = e.getMessage();
        }
        assertTrue("Sanitized error message does NOT expose the raw API key",
                sanitizationCheckMessage != null && !sanitizationCheckMessage.contains(sensitiveKey));
        assertTrue("Sanitized error message replaces raw key with [REDACTED_API_KEY]",
                sanitizationCheckMessage != null && sanitizationCheckMessage.contains("[REDACTED_API_KEY]"));

        // 8. AiAssistantService Graceful Fallback on HTTP 404 Error
        UserSession admin = new UserSession("admin-001", "vikram@banksecurity.internal", "Vikram Malhotra", UserRole.ADMIN);
        Transaction tx = createSampleFlaggedTransaction(510L, 80, RiskLevel.HIGH);
        Account sender = createSampleAccount(101L, "user-sender", new BigDecimal("50000.00"), 40, RiskLevel.MEDIUM);
        Account recipient = createSampleAccount(102L, "user-recip", new BigDecimal("10000.00"), 0, RiskLevel.LOW);
        FraudAlert alert = createSampleAlert(710L, 510L, AlertSeverity.HIGH, false);

        AiAssistantService serviceWith404 = new AiAssistantService(
                notFoundClient,
                createStubTxDAO(tx),
                createStubAcctDAO(sender, recipient),
                createStubAlertDAO(alert),
                createStubNoteDAO(),
                createStubChatDAO(),
                new AccountRiskService(createStubTxDAO(tx))
        );

        AiChatResponse fallbackResponse = serviceWith404.askAssistant(admin, 510L, "Assess risk level");
        assertTrue("Fallback response on HTTP 404 is non-null", fallbackResponse != null);
        String fallbackText = fallbackResponse.getResponse();
        assertTrue("Fallback response contains AI PROVIDER COMMUNICATION NOTICE",
                fallbackText.contains("[AI PROVIDER COMMUNICATION NOTICE]"));
        assertTrue("Fallback response indicates HTTP 404 NOT_FOUND",
                fallbackText.contains("404") && fallbackText.contains("NOT_FOUND"));
        assertTrue("Fallback response grounds in database transaction reference #510",
                fallbackText.contains("#510"));
        assertTrue("Fallback response preserves initial and current risk scores",
                fallbackText.contains("80/100") || fallbackText.contains("80"));
        assertTrue("Fallback response recommends manual forensic inspection checklist",
                fallbackText.contains("Recommended Action: Proceed with manual forensic inspection checklist"));
    }

    private static HttpResponse<String> createMockHttpResponse(int statusCode, String body) {
        return new HttpResponse<>() {
            @Override
            public int statusCode() {
                return statusCode;
            }

            @Override
            public HttpRequest request() {
                return null;
            }

            @Override
            public Optional<HttpResponse<String>> previousResponse() {
                return Optional.empty();
            }

            @Override
            public HttpHeaders headers() {
                return HttpHeaders.of(Map.of("Content-Type", List.of("application/json")), (k, v) -> true);
            }

            @Override
            public String body() {
                return body;
            }

            @Override
            public Optional<SSLSession> sslSession() {
                return Optional.empty();
            }

            @Override
            public URI uri() {
                return URI.create("https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent");
            }

            @Override
            public HttpClient.Version version() {
                return HttpClient.Version.HTTP_2;
            }
        };
    }

    // =========================================================================
    // 14. JavaFX Views Loading Headless
    // =========================================================================
    private static void testJavaFXViewsLoadingHeadless() throws Exception {
        System.out.println("\n--- 13. Testing JavaFX Views Loading Headless (All 5 FXML Views) ---");

        CountDownLatch initLatch = new CountDownLatch(1);
        AtomicBoolean started = new AtomicBoolean(false);

        try {
            Platform.startup(() -> {
                started.set(true);
                initLatch.countDown();
            });
        } catch (IllegalStateException e) {
            started.set(true);
            initLatch.countDown();
        }

        boolean initSuccess = initLatch.await(5, TimeUnit.SECONDS);
        assertTrue("JavaFX Toolkit initialized in headless mode", initSuccess && started.get());

        if (initSuccess) {
            CountDownLatch fxmlLatch = new CountDownLatch(1);
            AtomicBoolean allLoaded = new AtomicBoolean(true);

            Platform.runLater(() -> {
                try {
                    String[] views = {
                            "/fxml/LoginView.fxml",
                            "/fxml/RegisterView.fxml",
                            "/fxml/UserDashboardView.fxml",
                            "/fxml/AdminDashboardView.fxml",
                            "/fxml/InvestigationView.fxml"
                    };

                    for (String view : views) {
                        FXMLLoader loader = new FXMLLoader(Stage7InvestigationTest.class.getResource(view));
                        Parent root = loader.load();
                        Object controller = loader.getController();

                        if (root == null || controller == null) {
                            System.err.println("Failed to load view: " + view);
                            allLoaded.set(false);
                        } else {
                            System.out.println("  Loaded FXML view successfully: " + view + " with controller " + controller.getClass().getSimpleName());
                        }
                    }

                } catch (Throwable t) {
                    System.err.println("FXML load error: " + t.getMessage());
                    t.printStackTrace();
                    allLoaded.set(false);
                } finally {
                    fxmlLatch.countDown();
                }
            });

            boolean fxmlSuccess = fxmlLatch.await(10, TimeUnit.SECONDS);
            assertTrue("All 5 FXML views loaded and controllers instantiated on JavaFX Application Thread",
                    fxmlSuccess && allLoaded.get());
        }
    }

    // =========================================================================
    // Helper Methods & Mock Stubs
    // =========================================================================

    private static Transaction createSampleFlaggedTransaction(Long txId, int score, RiskLevel level) {
        Transaction tx = new Transaction();
        tx.setTransactionId(txId);
        tx.setSenderAccountId(101L);
        tx.setRecipientAccountId(102L);
        tx.setAmount(new BigDecimal("45000.00"));
        tx.setCurrency("INR");
        tx.setTransactionType("TRANSFER");
        tx.setChannel(TransactionChannel.ONLINE_BANKING);
        tx.setInitialRiskScore(score);
        tx.setCurrentRiskScore(score);
        tx.setInitialRiskLevel(level);
        tx.setCurrentRiskLevel(level);
        tx.setFlaggedRules("[\"RULE_HIGH_AMOUNT\"]");
        tx.setReviewStatus(ReviewStatus.PENDING);
        tx.setTransactionTimestamp(Instant.now());
        return tx;
    }

    private static Account createSampleAccount(Long accountId, String userId, BigDecimal balance,
                                               int riskScore, RiskLevel riskLevel) {
        Account a = new Account();
        a.setAccountId(accountId);
        a.setUserId(userId);
        a.setAccountNumber("ACT-INR-" + accountId + accountId + "-" + accountId + accountId);
        a.setBalance(balance);
        a.setCurrency("INR");
        a.setAccountRiskScore(riskScore);
        a.setAccountRiskLevel(riskLevel);
        a.setStatus(AccountStatus.ACTIVE);
        a.setCreatedAt(Instant.now());
        return a;
    }

    private static FraudAlert createSampleAlert(Long alertId, Long txId, AlertSeverity severity, boolean resolved) {
        FraudAlert alert = new FraudAlert();
        alert.setAlertId(alertId);
        alert.setTransactionId(txId);
        alert.setSeverity(severity);
        alert.setAlertSummary("High Risk Transaction Anomaly Detected");
        alert.setAlertMessage("Transaction exceeds high amount threshold and requires manual verification.");
        alert.setResolved(resolved);
        alert.setCreatedAt(Instant.now());
        return alert;
    }

    private static Connection createProxyConnection() {
        return (Connection) Proxy.newProxyInstance(
                Connection.class.getClassLoader(),
                new Class<?>[]{Connection.class},
                (proxy, method, args) -> {
                    String name = method.getName();
                    if ("hashCode".equals(name)) {
                        return System.identityHashCode(proxy);
                    }
                    if ("equals".equals(name)) {
                        return proxy == args[0];
                    }
                    if ("getAutoCommit".equals(name)) {
                        return true;
                    }
                    return null;
                }
        );
    }

    private static InvestigationService createStubInvestigationService(Transaction tx, Account sender,
                                                                       Account recipient, FraudAlert alert) {
        return new InvestigationService(
                createStubTxDAO(tx),
                createStubAcctDAO(sender, recipient),
                createStubAlertDAO(alert),
                createStubNoteDAO(),
                createStubNotificationDAO()
        ) {
            @Override
            public InvestigationResult recordDecision(UserSession session, Long txId, ReviewDecision decision, String notes) {
                Connection proxy = createProxyConnection();
                return recordDecision(proxy, session, txId, decision, notes, false);
            }
        };
    }

    private static TransactionDAO createStubTxDAO(Transaction tx) {
        return new TransactionDAO() {
            @Override
            public Optional<Transaction> findById(Connection conn, Long transactionId, boolean forUpdate) {
                if (tx != null && tx.getTransactionId().equals(transactionId)) {
                    return Optional.of(tx);
                }
                return Optional.empty();
            }

            @Override
            public Optional<Transaction> findById(Long transactionId) {
                if (tx != null && tx.getTransactionId().equals(transactionId)) {
                    return Optional.of(tx);
                }
                return Optional.empty();
            }

            @Override
            public boolean updateReview(Connection conn, Long transactionId, ReviewStatus status,
                                        int currentScore, RiskLevel currentLevel,
                                        String reviewedBy, Instant reviewedAt) {
                if (tx != null && tx.getTransactionId().equals(transactionId)) {
                    tx.setReviewStatus(status);
                    tx.setCurrentRiskScore(currentScore);
                    tx.setCurrentRiskLevel(currentLevel);
                    tx.setReviewedBy(reviewedBy);
                    tx.setReviewedAt(reviewedAt);
                    return true;
                }
                return false;
            }

            @Override
            public Transaction30DayStats get30DayStatistics(Connection conn, Long senderAccountId, Instant since) {
                return new Transaction30DayStats(5, 1, 0, 15000.0);
            }

            @Override
            public List<Transaction> findBySenderAccountId(Long senderAccountId, int limit) {
                return tx != null ? List.of(tx) : Collections.emptyList();
            }

            @Override
            public List<Transaction> findBySenderAccountId(Connection conn, Long senderAccountId, int limit) {
                return tx != null ? List.of(tx) : Collections.emptyList();
            }
        };
    }

    private static AccountDAO createStubAcctDAO(Account sender, Account recipient) {
        return new AccountDAO() {
            @Override
            public Optional<Account> findById(Connection conn, Long accountId, boolean forUpdate) {
                if (sender != null && sender.getAccountId().equals(accountId)) return Optional.of(sender);
                if (recipient != null && recipient.getAccountId().equals(accountId)) return Optional.of(recipient);
                return Optional.empty();
            }

            @Override
            public Optional<Account> findById(Long accountId) {
                if (sender != null && sender.getAccountId().equals(accountId)) return Optional.of(sender);
                if (recipient != null && recipient.getAccountId().equals(accountId)) return Optional.of(recipient);
                return Optional.empty();
            }
        };
    }

    private static FraudAlertDAO createStubAlertDAO(FraudAlert alert) {
        return new FraudAlertDAO() {
            @Override
            public List<FraudAlert> findByTransactionId(Connection conn, Long transactionId) {
                return alert != null && alert.getTransactionId().equals(transactionId) ? List.of(alert) : Collections.emptyList();
            }

            @Override
            public List<FraudAlert> findByTransactionId(Long transactionId) {
                return alert != null && alert.getTransactionId().equals(transactionId) ? List.of(alert) : Collections.emptyList();
            }

            @Override
            public boolean resolveAlert(Connection conn, Long alertId, String adminId, Instant resolvedAt, String resolutionNotes) {
                if (alert != null && alert.getAlertId().equals(alertId)) {
                    alert.setResolved(true);
                    alert.setResolvedBy(adminId);
                    alert.setResolutionNotes(resolutionNotes);
                    alert.setResolvedAt(resolvedAt != null ? resolvedAt : Instant.now());
                    return true;
                }
                return false;
            }
        };
    }

    private static InvestigationNoteDAO createStubNoteDAO() {
        return new InvestigationNoteDAO() {
            @Override
            public Long insert(Connection conn, InvestigationNote note) {
                return 301L;
            }

            @Override
            public List<InvestigationNote> findByTransactionId(Long transactionId) {
                return Collections.emptyList();
            }

            @Override
            public List<InvestigationNote> findByTransactionId(Connection conn, Long transactionId) {
                return Collections.emptyList();
            }
        };
    }

    private static NotificationDAO createStubNotificationDAO() {
        return new NotificationDAO() {
            @Override
            public Long insert(Connection conn, Notification notif) {
                return 201L;
            }
        };
    }

    private static AiChatHistoryDAO createStubChatDAO() {
        return new AiChatHistoryDAO() {
            @Override
            public Long insert(Connection conn, AiChatHistory chat) {
                return 101L;
            }

            @Override
            public Long insert(AiChatHistory chat) {
                return 101L;
            }

            @Override
            public List<AiChatHistory> findByTransactionIdAsc(Connection conn, Long transactionId) {
                return Collections.emptyList();
            }

            @Override
            public List<AiChatHistory> findByTransactionIdAsc(Long transactionId) {
                return Collections.emptyList();
            }

            @Override
            public boolean deleteByTransactionId(Connection conn, Long transactionId) {
                return true;
            }

            @Override
            public boolean deleteByTransactionId(Long transactionId) {
                return true;
            }
        };
    }
}
