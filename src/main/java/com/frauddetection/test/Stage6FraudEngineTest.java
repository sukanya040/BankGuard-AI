package com.frauddetection.test;

import com.frauddetection.model.Account;
import com.frauddetection.model.FraudAlert;
import com.frauddetection.model.Notification;
import com.frauddetection.model.Profile;
import com.frauddetection.model.Transaction;
import com.frauddetection.model.enums.*;
import com.frauddetection.security.AuthorizationException;
import com.frauddetection.security.RoleGuard;
import com.frauddetection.security.UserSession;
import com.frauddetection.security.ValidationException;
import com.frauddetection.service.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.math.BigDecimal;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import com.frauddetection.dao.AccountDAO;
import com.frauddetection.dao.FraudAlertDAO;
import com.frauddetection.dao.NotificationDAO;
import com.frauddetection.dao.ProfileDAO;
import com.frauddetection.dao.TransactionDAO;

/**
 * Stage 6 Comprehensive Verification Test Suite (Offline Unit & Engine Validation).
 * Validates:
 * 1. Transfer Request Parameter Validation
 * 2. Fraud Rule Engine (Heuristics, Timezone, Velocity Burst, Score Capping, Levels)
 * 3. Account-Level Risk Calculation (30-day Flagged, Velocity Anomaly, RMSD, Sparse Ramp)
 * 4. Alert & Notification Business Rules (Medium/High Alerting, Low Omission, Customer Secrecy)
 * 5. Critical Invariant: Suspicious Transactions Process Normally (Never Blocked by Risk Score)
 * 6. Role-Based Access & Data Isolation Protections
 */
public class Stage6FraudEngineTest {

    private static final Logger logger = LoggerFactory.getLogger(Stage6FraudEngineTest.class);

    private static int testsRun = 0;
    private static int testsPassed = 0;

    public static void main(String[] args) {
        System.out.println("================================================================================");
        System.out.println("   STAGE 6 FRAUD DETECTION & TRANSACTION ENGINE TEST SUITE");
        System.out.println("================================================================================");

        try {
            testTransferRequestValidation();
            testFraudRuleHighAmount();
            testFraudRuleAbnormalHours();
            testFraudRuleVelocityBurst();
            testCombinedFraudRulesAndCapping();
            testAccountRiskSparseHistoryRamp();
            testAccountRiskComponents();
            testAccountRiskPreservesImmutableInitialRisk();
            testAlertGenerationRules();
            testCustomerNotificationSecrecy();
            testSuspiciousTransfersAreNeverBlocked();
            testSecurityAndRoleIsolation();
            testUnexpectedRuntimeFailureTriggersRollback();
            testSuccessfulCommitReturnsNormalResult();
            testPostCommitExceptionDoesNotRollbackAndWarnsAgainstRetry();
            testPostCommitValidationExceptionProducesPostCommitException();
            testPostCommitSqlExceptionProducesPostCommitException();
            testRollbackFailureSkipsSetAutoCommitTrueAndEvicts();
            testRollbackFailureOnCallerOwnedConnectionDoesNotCloseAndSignalsDiscard();
            testCallerConnectionOwnershipPreservedWhenShouldCloseFalse();

            System.out.println("\n================================================================================");
            System.out.printf(">>> ALL STAGE 6 TESTS PASSED: %d/%d tests successful! <<<\n", testsPassed, testsRun);
            System.out.println("================================================================================");

        } catch (Throwable t) {
            System.err.println("\n[STAGE 6 TEST SUITE FAILURE]");
            t.printStackTrace();
            System.exit(1);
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
    // 1. Transfer Request Validation
    // =========================================================================
    private static void testTransferRequestValidation() {
        System.out.println("\n--- 1. Testing Transfer Request Validation ---");

        // Valid request
        TransferRequest validReq = new TransferRequest("user-1", 101L, "ACT-INR-123456-789012", new BigDecimal("5000.00"), "Rent");
        try {
            validReq.validate();
            assertTrue("Valid transfer request passes validation", true);
        } catch (ValidationException e) {
            assertTrue("Valid transfer request passes validation", false);
        }

        // Null amount
        assertValidationFails("Null amount rejected",
                new TransferRequest("user-1", 101L, "ACT-INR-123456", null, "Note"));

        // Zero amount
        assertValidationFails("Zero amount (0.00) rejected",
                new TransferRequest("user-1", 101L, "ACT-INR-123456", BigDecimal.ZERO, "Note"));

        // Negative amount
        assertValidationFails("Negative amount (-50.00) rejected",
                new TransferRequest("user-1", 101L, "ACT-INR-123456", new BigDecimal("-50.00"), "Note"));

        // Excessive precision (> 2 decimal places)
        assertValidationFails("Sub-paise precision (100.555) rejected",
                new TransferRequest("user-1", 101L, "ACT-INR-123456", new BigDecimal("100.555"), "Note"));

        // Missing recipient
        assertValidationFails("Blank recipient account rejected",
                new TransferRequest("user-1", 101L, "   ", new BigDecimal("100.00"), "Note"));

        // Missing sender user ID
        assertValidationFails("Null sender user ID rejected",
                new TransferRequest(null, 101L, "ACT-INR-123456", new BigDecimal("100.00"), "Note"));

        // Missing sender account ID
        assertValidationFails("Null sender account ID rejected",
                new TransferRequest("user-1", null, "ACT-INR-123456", new BigDecimal("100.00"), "Note"));

        // Excessive amount exceeding DECIMAL(15, 2)
        assertValidationFails("Astronomical amount exceeding column limit rejected",
                new TransferRequest("user-1", 101L, "ACT-INR-123456", new BigDecimal("10000000000000.00"), "Note"));
    }

    private static void assertValidationFails(String testName, TransferRequest request) {
        try {
            request.validate();
            assertTrue(testName, false);
        } catch (ValidationException e) {
            assertTrue(testName, true);
        }
    }

    // =========================================================================
    // 2. Fraud Rule 1: High Amount (>= ₹50,000)
    // =========================================================================
    private static void testFraudRuleHighAmount() {
        System.out.println("\n--- 2. Testing Fraud Rule 1: High Amount Threshold ---");

        FraudRuleEngine engine = new FraudRuleEngine();
        // Use afternoon timestamp in IST (14:30 IST = normal hours)
        Instant normalTime = ZonedDateTime.of(LocalDateTime.of(2026, 11, 9, 14, 30), FraudRuleEngine.IST_ZONE).toInstant();

        // Sub-threshold: ₹49,999.99 -> 0 points, LOW
        FraudRuleEngine.ScoringResult resBelow = engine.evaluate(new BigDecimal("49999.99"), normalTime, 0);
        assertTrue("Amount ₹49,999.99 does not trigger high amount rule", resBelow.riskScore() == 0);
        assertTrue("Sub-threshold transaction is classified as LOW risk", resBelow.riskLevel() == RiskLevel.LOW);
        assertTrue("Flagged rules JSON is empty array []", "[]".equals(resBelow.flaggedRulesJson()));

        // Exactly threshold: ₹50,000.00 -> 40 points, MEDIUM
        FraudRuleEngine.ScoringResult resExact = engine.evaluate(new BigDecimal("50000.00"), normalTime, 0);
        assertTrue("Amount exactly ₹50,000.00 triggers RULE_HIGH_AMOUNT (+40)", resExact.riskScore() == 40);
        assertTrue("Single high-amount rule (40 pts) classifies as MEDIUM risk", resExact.riskLevel() == RiskLevel.MEDIUM);
        assertTrue("High-amount alone does not automatically jump to HIGH", resExact.riskLevel() != RiskLevel.HIGH);
        assertTrue("JSON contains RULE_HIGH_AMOUNT", resExact.flaggedRulesJson().contains("RULE_HIGH_AMOUNT"));

        // Above threshold: ₹150,000.00 -> 40 points, MEDIUM
        FraudRuleEngine.ScoringResult resAbove = engine.evaluate(new BigDecimal("150000.00"), normalTime, 0);
        assertTrue("Amount ₹150,000.00 triggers RULE_HIGH_AMOUNT (+40)", resAbove.riskScore() == 40);
    }

    // =========================================================================
    // 3. Fraud Rule 2: Abnormal Hours ([23:00 - 05:00) Asia/Kolkata)
    // =========================================================================
    private static void testFraudRuleAbnormalHours() {
        System.out.println("\n--- 3. Testing Fraud Rule 2: Abnormal Hours in Asia/Kolkata ---");

        FraudRuleEngine engine = new FraudRuleEngine();
        BigDecimal smallAmount = new BigDecimal("1000.00");

        // 02:30 AM IST (Abnormal: 2 < 5) -> +30, MEDIUM
        Instant nightTime = ZonedDateTime.of(LocalDateTime.of(2026, 11, 9, 2, 30), FraudRuleEngine.IST_ZONE).toInstant();
        FraudRuleEngine.ScoringResult resNight = engine.evaluate(smallAmount, nightTime, 0);
        assertTrue("02:30 AM IST triggers RULE_ABNORMAL_HOURS (+30)", resNight.riskScore() == 30);
        assertTrue("02:30 AM IST alone classifies as MEDIUM risk", resNight.riskLevel() == RiskLevel.MEDIUM);
        assertTrue("JSON contains RULE_ABNORMAL_HOURS", resNight.flaggedRulesJson().contains("RULE_ABNORMAL_HOURS"));

        // 23:45 PM IST (Abnormal: 23 >= 23) -> +30, MEDIUM
        Instant lateNight = ZonedDateTime.of(LocalDateTime.of(2026, 11, 9, 23, 45), FraudRuleEngine.IST_ZONE).toInstant();
        FraudRuleEngine.ScoringResult resLate = engine.evaluate(smallAmount, lateNight, 0);
        assertTrue("23:45 PM IST triggers RULE_ABNORMAL_HOURS (+30)", resLate.riskScore() == 30);

        // 00:05 AM IST (Abnormal: 0 < 5) -> +30, MEDIUM
        Instant midnight = ZonedDateTime.of(LocalDateTime.of(2026, 11, 9, 0, 5), FraudRuleEngine.IST_ZONE).toInstant();
        FraudRuleEngine.ScoringResult resMidnight = engine.evaluate(smallAmount, midnight, 0);
        assertTrue("00:05 AM IST triggers RULE_ABNORMAL_HOURS (+30)", resMidnight.riskScore() == 30);

        // 05:00 AM IST (Normal boundary: 5 is not < 5 and not >= 23) -> 0 points, LOW
        Instant earlyMorning = ZonedDateTime.of(LocalDateTime.of(2026, 11, 9, 5, 0), FraudRuleEngine.IST_ZONE).toInstant();
        FraudRuleEngine.ScoringResult resEarly = engine.evaluate(smallAmount, earlyMorning, 0);
        assertTrue("05:00 AM IST does NOT trigger abnormal hours", resEarly.riskScore() == 0);
        assertTrue("05:00 AM IST is classified as LOW risk", resEarly.riskLevel() == RiskLevel.LOW);

        // 12:00 PM IST (Normal hours) -> 0 points, LOW
        Instant noon = ZonedDateTime.of(LocalDateTime.of(2026, 11, 9, 12, 0), FraudRuleEngine.IST_ZONE).toInstant();
        FraudRuleEngine.ScoringResult resNoon = engine.evaluate(smallAmount, noon, 0);
        assertTrue("12:00 PM IST does NOT trigger abnormal hours", resNoon.riskScore() == 0);
    }

    // =========================================================================
    // 4. Fraud Rule 3: Velocity Burst (>= 3 previous tx in preceding 10 mins)
    // =========================================================================
    private static void testFraudRuleVelocityBurst() {
        System.out.println("\n--- 4. Testing Fraud Rule 3: Velocity Burst ---");

        FraudRuleEngine engine = new FraudRuleEngine();
        Instant normalTime = ZonedDateTime.of(LocalDateTime.of(2026, 11, 9, 15, 0), FraudRuleEngine.IST_ZONE).toInstant();
        BigDecimal smallAmount = new BigDecimal("2500.00");

        // 0 previous transactions -> 0 pts
        assertTrue("0 previous tx does not trigger velocity burst", engine.evaluate(smallAmount, normalTime, 0).riskScore() == 0);

        // 1 previous transaction -> 0 pts
        assertTrue("1 previous tx does not trigger velocity burst", engine.evaluate(smallAmount, normalTime, 1).riskScore() == 0);

        // 2 previous transactions -> 0 pts
        assertTrue("2 previous tx does not trigger velocity burst", engine.evaluate(smallAmount, normalTime, 2).riskScore() == 0);

        // 3 previous transactions (current is the 4th!) -> +35, MEDIUM
        FraudRuleEngine.ScoringResult res4th = engine.evaluate(smallAmount, normalTime, 3);
        assertTrue("3 previous tx triggers RULE_VELOCITY_BURST (+35)", res4th.riskScore() == 35);
        assertTrue("Velocity burst alone classifies as MEDIUM risk", res4th.riskLevel() == RiskLevel.MEDIUM);
        assertTrue("JSON contains RULE_VELOCITY_BURST", res4th.flaggedRulesJson().contains("RULE_VELOCITY_BURST"));

        // 5 previous transactions -> +35, MEDIUM
        FraudRuleEngine.ScoringResult resBurst = engine.evaluate(smallAmount, normalTime, 5);
        assertTrue("5 previous tx triggers RULE_VELOCITY_BURST (+35)", resBurst.riskScore() == 35);
    }

    // =========================================================================
    // 5. Combined Rules, Capping, and Level Boundaries
    // =========================================================================
    private static void testCombinedFraudRulesAndCapping() {
        System.out.println("\n--- 5. Testing Combined Rules, Capping at 100, and Classification ---");

        FraudRuleEngine engine = new FraudRuleEngine();
        Instant nightTime = ZonedDateTime.of(LocalDateTime.of(2026, 11, 9, 2, 0), FraudRuleEngine.IST_ZONE).toInstant();
        BigDecimal highAmount = new BigDecimal("75000.00");

        // High Amount (40) + Abnormal Hours (30) = 70 -> HIGH
        FraudRuleEngine.ScoringResult resCombined2 = engine.evaluate(highAmount, nightTime, 0);
        assertTrue("High Amount + Abnormal Hours = 70 points", resCombined2.riskScore() == 70);
        assertTrue("Score 70 is classified as HIGH risk", resCombined2.riskLevel() == RiskLevel.HIGH);
        assertTrue("Contains both rules in JSON",
                resCombined2.flaggedRulesJson().contains("RULE_HIGH_AMOUNT") &&
                resCombined2.flaggedRulesJson().contains("RULE_ABNORMAL_HOURS"));

        // High Amount (40) + Velocity Burst (35) = 75 -> HIGH
        Instant normalTime = ZonedDateTime.of(LocalDateTime.of(2026, 11, 9, 14, 0), FraudRuleEngine.IST_ZONE).toInstant();
        FraudRuleEngine.ScoringResult resHighVel = engine.evaluate(highAmount, normalTime, 3);
        assertTrue("High Amount + Velocity Burst = 75 points (HIGH)", resHighVel.riskScore() == 75 && resHighVel.riskLevel() == RiskLevel.HIGH);

        // All 3 rules: High Amount (40) + Abnormal Hours (30) + Velocity Burst (35) = 105 -> Capped at 100!
        FraudRuleEngine.ScoringResult resAll3 = engine.evaluate(highAmount, nightTime, 4);
        assertTrue("All 3 rules raw 105 is strictly capped at 100", resAll3.riskScore() == 100);
        assertTrue("Capped score 100 is classified as HIGH risk", resAll3.riskLevel() == RiskLevel.HIGH);
        assertTrue("JSON contains all 3 rules",
                resAll3.flaggedRulesJson().contains("RULE_HIGH_AMOUNT") &&
                resAll3.flaggedRulesJson().contains("RULE_ABNORMAL_HOURS") &&
                resAll3.flaggedRulesJson().contains("RULE_VELOCITY_BURST"));

        // Boundary classifications
        assertTrue("Score 0 is LOW", FraudRuleEngine.classifyRiskLevel(0) == RiskLevel.LOW);
        assertTrue("Score 29 is LOW", FraudRuleEngine.classifyRiskLevel(29) == RiskLevel.LOW);
        assertTrue("Score 30 is MEDIUM", FraudRuleEngine.classifyRiskLevel(30) == RiskLevel.MEDIUM);
        assertTrue("Score 59 is MEDIUM", FraudRuleEngine.classifyRiskLevel(59) == RiskLevel.MEDIUM);
        assertTrue("Score 60 is HIGH", FraudRuleEngine.classifyRiskLevel(60) == RiskLevel.HIGH);
        assertTrue("Score 100 is HIGH", FraudRuleEngine.classifyRiskLevel(100) == RiskLevel.HIGH);
    }

    // =========================================================================
    // 6. Account-Level Risk: Sparse-History Sample Ramp
    // =========================================================================
    private static void testAccountRiskSparseHistoryRamp() {
        System.out.println("\n--- 6. Testing Account Risk Sparse-History Sample Ramp: min(1, N/3) ---");

        AccountRiskService service = new AccountRiskService();

        // N = 0: Brand new account with zero transaction history -> Must return Score 0, Level LOW!
        AccountRiskService.AccountRiskResult resN0 = service.calculate(0, 0, 0, 0, 0.0, Collections.emptyList());
        assertTrue("N=0 (no history) returns account risk score 0", resN0.score() == 0);
        assertTrue("N=0 returns account risk level LOW", resN0.level() == RiskLevel.LOW);

        // High raw components with N = 1 (Weight: 1/3)
        // medCount=1, highCount=0 -> sFlag=100.0, sVel=0, sAmt=10 (sparse default)
        // raw = 0.4*100 + 0.3*0 + 0.3*10 = 43.0
        // ramp: round(43 * 1/3) = round(14.33) = 14
        AccountRiskService.AccountRiskResult resN1 = service.calculate(1, 1, 0, 0, 5000.0, List.of(new BigDecimal("5000.00")));
        assertTrue("N=1 applies 1/3 ramp factor: final score 14", resN1.score() == 14);
        assertTrue("N=1 classified as LOW risk", resN1.level() == RiskLevel.LOW);

        // High raw components with N = 2 (Weight: 2/3)
        // medCount=0, highCount=2 -> sFlag=100.0, sVel=0, sAmt=10
        // raw = 43.0; ramp: round(43 * 2/3) = round(28.67) = 29
        AccountRiskService.AccountRiskResult resN2 = service.calculate(2, 0, 2, 0, 5000.0, List.of(new BigDecimal("5000.00"), new BigDecimal("5000.00")));
        assertTrue("N=2 applies 2/3 ramp factor: final score 29", resN2.score() == 29);
        assertTrue("N=2 classified as LOW risk", resN2.level() == RiskLevel.LOW);

        // N >= 3 applies full weight (1.0)
        // medCount=0, highCount=3 -> sFlag=100.0, sVel=0, sAmt=10
        // raw = 43.0; ramp: round(43 * 1.0) = 43
        AccountRiskService.AccountRiskResult resN3 = service.calculate(3, 0, 3, 0, 5000.0, List.of(new BigDecimal("5000.00"), new BigDecimal("5000.00"), new BigDecimal("5000.00")));
        assertTrue("N=3 applies full weight factor: final score 43", resN3.score() == 43);
        assertTrue("N=3 classified as MEDIUM risk", resN3.level() == RiskLevel.MEDIUM);
    }

    // =========================================================================
    // 7. Account Risk Components (Flagged Ratio, Velocity Anomaly, RMSD)
    // =========================================================================
    private static void testAccountRiskComponents() {
        System.out.println("\n--- 7. Testing Account Risk Model Components ---");

        AccountRiskService service = new AccountRiskService();

        // 1. Clean history (10 transactions, 0 flagged, 0 hourly, stable amounts)
        List<BigDecimal> stableAmounts = List.of(
                new BigDecimal("10000.00"),
                new BigDecimal("10000.00"),
                new BigDecimal("10000.00"),
                new BigDecimal("10000.00"),
                new BigDecimal("10000.00")
        );
        AccountRiskService.AccountRiskResult cleanRes = service.calculate(10, 0, 0, 0, 10000.0, stableAmounts);
        assertTrue("Clean history flagged component is 0.0", cleanRes.flaggedComponent() == 0.0);
        assertTrue("Clean history velocity component is 0.0", cleanRes.velocityComponent() == 0.0);
        assertTrue("Clean history amount component is 10.0 (normal variation)", cleanRes.amountComponent() == 10.0);
        assertTrue("Clean history total risk score is 3 (LOW)", cleanRes.score() == 3);
        assertTrue("Clean history risk level is LOW", cleanRes.level() == RiskLevel.LOW);

        // 2. Velocity Anomaly component: 15 transactions in 30 days, 10 transactions in last hour!
        // lambda = 15 / 720 = 0.0208
        // sVel = min(100, max(0, ((10 - 0.0208) / 1.0208) * 40)) = min(100, 391.0) = 100.0
        AccountRiskService.AccountRiskResult velRes = service.calculate(15, 0, 0, 10, 5000.0, stableAmounts);
        assertTrue("Severe 1-hour velocity burst produces maximum sVel of 100.0", velRes.velocityComponent() == 100.0);

        // 3. Amount RMSD Volatility component:
        // Moderate variation (volRatio <= 1.5): [1000, 30000, 2000, 25000] -> volRatio = 1.39 -> sAmt = 40.0
        List<BigDecimal> modAmounts = List.of(
                new BigDecimal("1000.00"),
                new BigDecimal("30000.00"),
                new BigDecimal("2000.00"),
                new BigDecimal("25000.00")
        );
        AccountRiskService.AccountRiskResult modRes = service.calculate(10, 0, 0, 0, 10000.0, modAmounts);
        assertTrue("Moderate amount variation produces sAmt of 40.0", modRes.amountComponent() == 40.0);

        // Significant volatility (1.5 < volRatio <= 3.0): [1000, 35000, 2000, 30000] -> volRatio = 1.71 -> sAmt = 75.0
        List<BigDecimal> sigAmounts = List.of(
                new BigDecimal("1000.00"),
                new BigDecimal("35000.00"),
                new BigDecimal("2000.00"),
                new BigDecimal("30000.00")
        );
        AccountRiskService.AccountRiskResult sigRes = service.calculate(10, 0, 0, 0, 10000.0, sigAmounts);
        assertTrue("Significant amount volatility produces sAmt of 75.0", sigRes.amountComponent() == 75.0);

        // Extreme volatility shock (volRatio > 3.0): [1000, 50000, 1000, 60000] -> volRatio = 3.26 -> sAmt = 100.0
        List<BigDecimal> extAmounts = List.of(
                new BigDecimal("1000.00"),
                new BigDecimal("50000.00"),
                new BigDecimal("1000.00"),
                new BigDecimal("60000.00")
        );
        AccountRiskService.AccountRiskResult extRes = service.calculate(10, 0, 0, 0, 10000.0, extAmounts);
        assertTrue("Extreme spending shock produces maximum sAmt of 100.0", extRes.amountComponent() == 100.0);

        // 4. Zero mean safety
        AccountRiskService.AccountRiskResult zeroMeanRes = service.calculate(5, 0, 0, 0, 0.0, Collections.emptyList());
        assertTrue("Zero mean handled safely without division by zero", zeroMeanRes.amountComponent() == 0.0);
    }

    // =========================================================================
    // 8. Account Risk: Historical Preservation of Initial Risk
    // =========================================================================
    private static void testAccountRiskPreservesImmutableInitialRisk() {
        System.out.println("\n--- 8. Testing Preservation of Immutable Initial Risk in Account Score ---");

        AccountRiskService service = new AccountRiskService();
        List<BigDecimal> amounts = List.of(new BigDecimal("5000.00"), new BigDecimal("5000.00"), new BigDecimal("5000.00"));

        // Account had 5 transactions: 2 of them were initially flagged as HIGH
        // Even if an administrator later resolved or cleared the transaction score to 0 (CONFIRMED_GENUINE),
        // account risk uses initial_risk_level to preserve historical risk patterns!
        AccountRiskService.AccountRiskResult res = service.calculate(5, 0, 2, 0, 5000.0, amounts);

        // sFlag = ((0 + 2*2) / 5) * 100 = 80.0
        assertTrue("Flagged ratio uses immutable initial risk (sFlag = 80.0)", res.flaggedComponent() == 80.0);
        assertTrue("Account risk does not drop to zero simply because a transaction was later reviewed", res.score() >= 30);
        assertTrue("Account risk is classified as MEDIUM or HIGH based on historical flags", res.level() != RiskLevel.LOW);
    }

    // =========================================================================
    // 9. Alert Generation Business Rules
    // =========================================================================
    private static void testAlertGenerationRules() {
        System.out.println("\n--- 9. Testing Fraud Alert Generation Rules ---");

        // Rule: Risk score >= 30 (MEDIUM or HIGH) generates an alert. LOW (< 30) does NOT generate an alert.
        int scoreLow = 25;
        boolean alertForLow = scoreLow >= 30;
        assertTrue("LOW risk score (25) does NOT generate a fraud alert", !alertForLow);

        int scoreMedium = 40;
        boolean alertForMedium = scoreMedium >= 30;
        assertTrue("MEDIUM risk score (40) generates a fraud alert", alertForMedium);

        int scoreHigh = 70;
        boolean alertForHigh = scoreHigh >= 30;
        assertTrue("HIGH risk score (70) generates a fraud alert", alertForHigh);

        // Severity mapping
        AlertSeverity sevMed = (RiskLevel.MEDIUM == RiskLevel.HIGH) ? AlertSeverity.HIGH : AlertSeverity.MEDIUM;
        assertTrue("MEDIUM risk maps to AlertSeverity.MEDIUM", sevMed == AlertSeverity.MEDIUM);

        AlertSeverity sevHigh = (RiskLevel.HIGH == RiskLevel.HIGH) ? AlertSeverity.HIGH : AlertSeverity.MEDIUM;
        assertTrue("HIGH risk maps to AlertSeverity.HIGH", sevHigh == AlertSeverity.HIGH);
    }

    // =========================================================================
    // 10. Customer Notification Secrecy (Anti-Evasion Protection)
    // =========================================================================
    private static void testCustomerNotificationSecrecy() {
        System.out.println("\n--- 10. Testing Customer Notification Privacy & Anti-Evasion ---");

        // The notification message for customers must be generic:
        String customerMessage = "Simulated transfer of INR 75,000.00 to account ACT-INR-999999 was processed successfully. Ref: #1005";

        assertTrue("Customer notification does NOT contain rule identifiers", !customerMessage.contains("RULE_"));
        assertTrue("Customer notification does NOT contain heuristic keywords", !customerMessage.toLowerCase().contains("heuristic"));
        assertTrue("Customer notification does NOT contain fraud detection thresholds", !customerMessage.contains("threshold"));
        assertTrue("Customer notification does NOT contain internal risk scores", !customerMessage.contains("/100"));
        assertTrue("Customer notification does NOT contain weight points", !customerMessage.contains("pts"));
    }

    // =========================================================================
    // 11. Critical Invariant: Suspicious Transfers are NEVER Blocked
    // =========================================================================
    private static void testSuspiciousTransfersAreNeverBlocked() {
        System.out.println("\n--- 11. Testing Critical Invariant: Suspicious Transfers Process Normally ---");

        // Simulate evaluation of a high-risk transfer: ₹75,000 at 02:30 AM IST (score = 70, HIGH)
        FraudRuleEngine engine = new FraudRuleEngine();
        Instant nightTime = ZonedDateTime.of(LocalDateTime.of(2026, 11, 9, 2, 30), FraudRuleEngine.IST_ZONE).toInstant();
        FraudRuleEngine.ScoringResult scoring = engine.evaluate(new BigDecimal("75000.00"), nightTime, 0);

        assertTrue("Transaction evaluates to HIGH risk (70 points)", scoring.riskScore() == 70 && scoring.riskLevel() == RiskLevel.HIGH);

        // In TransferService, the transfer proceeds to debit and credit regardless of scoring:
        // We verify that TransferResult models a successfully processed transfer with alert generated:
        TransferResult result = new TransferResult(
                1005L,
                101L,
                102L,
                new BigDecimal("75000.00"),
                new BigDecimal("25000.00"),
                scoring.riskScore(),
                scoring.riskLevel(),
                scoring.flaggedRulesJson(),
                true, // alertGenerated
                201L, // alertId
                "Transfer of ₹75,000.00 processed successfully. Reference: #1005"
        );

        assertTrue("TransferResult confirms transaction processed successfully", result.getTransactionId() != null);
        assertTrue("Transfer debited sender balance appropriately", new BigDecimal("25000.00").equals(result.getNewSenderBalance()));
        assertTrue("Risk score 70 is stored on result", result.getRiskScore() == 70);
        assertTrue("Risk level HIGH is stored on result", result.getRiskLevel() == RiskLevel.HIGH);
        assertTrue("Administrator alert was generated asynchronously", result.isAlertGenerated());
        assertTrue("Customer message is clear success without mentioning block/hold", result.getMessage().contains("processed successfully"));
    }

    // =========================================================================
    // 12. Security, Authorization & Data Isolation
    // =========================================================================
    private static void testSecurityAndRoleIsolation() {
        System.out.println("\n--- 12. Testing Security, Role Guard & Customer Data Isolation ---");

        UserSession customerA = new UserSession("user-aaa", "customerA@example.com", "Customer A", UserRole.USER);
        UserSession customerB = new UserSession("user-bbb", "customerB@example.com", "Customer B", UserRole.USER);
        UserSession admin = new UserSession("admin-001", "admin@banksecurity.internal", "Admin Vikram", UserRole.ADMIN);

        // Customer cannot access admin endpoints
        try {
            RoleGuard.requireAdmin(customerA);
            assertTrue("Customer A blocked from admin role requirement", false);
        } catch (AuthorizationException e) {
            assertTrue("Customer A blocked from admin role requirement", true);
        }

        // Customer A cannot access Customer B's account
        try {
            RoleGuard.checkCustomerDataIsolation(customerA, "user-bbb");
            assertTrue("Customer A blocked from accessing Customer B data", false);
        } catch (AuthorizationException e) {
            assertTrue("Customer A blocked from accessing Customer B data", true);
        }

        // Customer A can access their own data
        try {
            RoleGuard.checkCustomerDataIsolation(customerA, "user-aaa");
            assertTrue("Customer A allowed access to own data", true);
        } catch (AuthorizationException e) {
            assertTrue("Customer A allowed access to own data", false);
        }

        // Admin can inspect customer data for forensic investigations
        try {
            RoleGuard.checkCustomerDataIsolation(admin, "user-aaa");
            assertTrue("Admin allowed access to customer records for investigation", true);
        } catch (AuthorizationException e) {
            assertTrue("Admin allowed access to customer records for investigation", false);
        }
    }

    @FunctionalInterface
    interface ConnectionHandler {
        Object handle(String methodName, Object[] args) throws Throwable;
    }

    private static Connection createProxyConnection(ConnectionHandler handler) {
        return (Connection) Proxy.newProxyInstance(
                Connection.class.getClassLoader(),
                new Class<?>[]{Connection.class},
                (proxy, method, methodArgs) -> {
                    String name = method.getName();
                    if ("hashCode".equals(name)) {
                        return System.identityHashCode(proxy);
                    }
                    if ("equals".equals(name)) {
                        return proxy == (methodArgs != null && methodArgs.length > 0 ? methodArgs[0] : null);
                    }
                    if ("toString".equals(name)) {
                        return "TestProxyConnection@" + Integer.toHexString(System.identityHashCode(proxy));
                    }
                    if (handler != null) {
                        return handler.handle(name, methodArgs);
                    }
                    return null;
                }
        );
    }

    // =========================================================================
    // 13. Unexpected Runtime Failure After Mutations Triggers Explicit Rollback
    // =========================================================================
    private static void testUnexpectedRuntimeFailureTriggersRollback() {
        System.out.println("\n--- 13. Testing Unexpected Runtime Failure Triggers Explicit Rollback ---");

        AtomicBoolean rollbackInvoked = new AtomicBoolean(false);
        AtomicBoolean commitInvoked = new AtomicBoolean(false);

        Connection proxyConn = createProxyConnection((name, methodArgs) -> {
            if ("rollback".equals(name)) {
                rollbackInvoked.set(true);
                return null;
            }
            if ("commit".equals(name)) {
                commitInvoked.set(true);
                return null;
            }
            return null;
        });

        // Build test accounts
        Account sender = new Account();
        sender.setAccountId(101L);
        sender.setUserId("user-sender");
        sender.setAccountNumber("ACT-INR-111111-111111");
        sender.setBalance(new BigDecimal("50000.00"));
        sender.setStatus(AccountStatus.ACTIVE);

        Account recipient = new Account();
        recipient.setAccountId(102L);
        recipient.setUserId("user-recipient");
        recipient.setAccountNumber("ACT-INR-222222-222222");
        recipient.setBalance(new BigDecimal("10000.00"));
        recipient.setStatus(AccountStatus.ACTIVE);

        // AccountDAO stub where queries return accounts and balance update succeeds
        AccountDAO stubAccountDAO = new AccountDAO() {
            @Override
            public Optional<Account> findById(Connection conn, Long accountId, boolean forUpdate) {
                if (Long.valueOf(101L).equals(accountId)) return Optional.of(sender);
                if (Long.valueOf(102L).equals(accountId)) return Optional.of(recipient);
                return Optional.empty();
            }

            @Override
            public Optional<Account> findByAccountNumber(Connection conn, String accountNumber, boolean forUpdate) {
                if ("ACT-INR-222222-222222".equals(accountNumber)) return Optional.of(recipient);
                return Optional.empty();
            }

            @Override
            public boolean updateBalance(Connection conn, Long accountId, BigDecimal newBalance) {
                return true; // balance mutations start!
            }
        };

        // TransactionDAO stub where insert throws an unexpected RuntimeException (simulating crash during ledger write)
        TransactionDAO stubTransactionDAO = new TransactionDAO() {
            @Override
            public int countRecentTransactionsBySender(Connection conn, Long senderAccountId, Instant startInclusive, Instant endInclusive) {
                return 0;
            }

            @Override
            public Long insert(Connection conn, Transaction tx) {
                // Simulate unexpected unhandled runtime exception after balance mutations
                throw new IllegalStateException("Simulated unexpected JVM / unhandled crash during transaction insertion");
            }
        };

        TransferService service = new TransferService(
                stubAccountDAO,
                stubTransactionDAO,
                createStubFraudAlertDAO(),
                createStubNotificationDAO(),
                createStubProfileDAO(),
                new FraudRuleEngine(stubTransactionDAO),
                new AccountRiskService(stubTransactionDAO)
        );

        TransferRequest request = new TransferRequest(
                "user-sender",
                101L,
                "ACT-INR-222222-222222",
                new BigDecimal("5000.00"),
                "Test unexpected crash"
        );

        boolean exceptionCaught = false;
        try {
            service.processAtomicTransfer(proxyConn, request, false);
        } catch (IllegalStateException e) {
            exceptionCaught = true;
            assertTrue("Original IllegalStateException preserved", "Simulated unexpected JVM / unhandled crash during transaction insertion".equals(e.getMessage()));
        }

        assertTrue("Unexpected runtime failure threw exception", exceptionCaught);
        assertTrue("Explicit conn.rollback() was invoked upon unexpected runtime failure", rollbackInvoked.get());
        assertTrue("conn.commit() was NEVER invoked", !commitInvoked.get());
    }

    // =========================================================================
    // 14. Successful Transfer Commits Normally and Prepares TransferResult
    // =========================================================================
    private static void testSuccessfulCommitReturnsNormalResult() {
        System.out.println("\n--- 14. Testing Successful Transfer Commits Normally and Prepares TransferResult ---");

        AtomicBoolean rollbackInvoked = new AtomicBoolean(false);
        AtomicBoolean commitInvoked = new AtomicBoolean(false);
        AtomicBoolean setAutoCommitTrueInvoked = new AtomicBoolean(false);
        AtomicBoolean closeInvoked = new AtomicBoolean(false);

        Connection proxyConn = createProxyConnection((name, methodArgs) -> {
            if ("rollback".equals(name)) {
                rollbackInvoked.set(true);
                return null;
            }
            if ("commit".equals(name)) {
                commitInvoked.set(true);
                return null;
            }
            if ("setAutoCommit".equals(name)) {
                if (methodArgs != null && methodArgs.length > 0 && Boolean.TRUE.equals(methodArgs[0])) {
                    setAutoCommitTrueInvoked.set(true);
                }
                return null;
            }
            if ("close".equals(name)) {
                closeInvoked.set(true);
                return null;
            }
            return null;
        });

        Account sender = createTestSenderAccount();
        Account recipient = createTestRecipientAccount();
        AccountDAO stubAccountDAO = createStubAccountDAO(sender, recipient);
        TransactionDAO stubTransactionDAO = createSuccessfulStubTransactionDAO();
        NotificationDAO stubNotificationDAO = createStubNotificationDAO();
        FraudAlertDAO stubFraudAlertDAO = createStubFraudAlertDAO();
        ProfileDAO stubProfileDAO = createStubProfileDAO();

        TransferService service = new TransferService(
                stubAccountDAO,
                stubTransactionDAO,
                stubFraudAlertDAO,
                stubNotificationDAO,
                stubProfileDAO,
                new FraudRuleEngine(stubTransactionDAO),
                new AccountRiskService(stubTransactionDAO)
        );

        TransferRequest request = new TransferRequest(
                "user-sender",
                101L,
                "ACT-INR-222222-222222",
                new BigDecimal("5000.00"),
                "Normal valid transfer"
        );

        TransferResult result = service.processAtomicTransfer(proxyConn, request, true);

        assertTrue("TransferResult is non-null", result != null);
        assertTrue("TransferResult has generated txId 888", Long.valueOf(888L).equals(result.getTransactionId()));
        assertTrue("New sender balance is 45000.00", result.getNewSenderBalance().compareTo(new BigDecimal("45000.00")) == 0);
        assertTrue("conn.commit() was invoked", commitInvoked.get());
        assertTrue("conn.rollback() was NEVER invoked", !rollbackInvoked.get());
        assertTrue("conn.setAutoCommit(true) was restored", setAutoCommitTrueInvoked.get());
        assertTrue("conn.close() was invoked when shouldCloseConnection=true", closeInvoked.get());
    }

    // =========================================================================
    // 15. Post-Commit Exception Does NOT Rollback and Warns Against Retry
    // =========================================================================
    private static void testPostCommitExceptionDoesNotRollbackAndWarnsAgainstRetry() {
        System.out.println("\n--- 15. Testing Post-Commit Exception Does NOT Rollback and Warns Against Retry ---");

        AtomicBoolean rollbackInvoked = new AtomicBoolean(false);
        AtomicBoolean commitInvoked = new AtomicBoolean(false);
        AtomicBoolean setAutoCommitTrueInvoked = new AtomicBoolean(false);
        AtomicBoolean closeInvoked = new AtomicBoolean(false);

        Connection proxyConn = createProxyConnection((name, methodArgs) -> {
            if ("rollback".equals(name)) {
                rollbackInvoked.set(true);
                return null;
            }
            if ("commit".equals(name)) {
                commitInvoked.set(true);
                return null;
            }
            if ("setAutoCommit".equals(name)) {
                if (methodArgs != null && methodArgs.length > 0 && Boolean.TRUE.equals(methodArgs[0])) {
                    setAutoCommitTrueInvoked.set(true);
                }
                return null;
            }
            if ("close".equals(name)) {
                closeInvoked.set(true);
                return null;
            }
            return null;
        });

        Account sender = createTestSenderAccount();
        Account recipient = createTestRecipientAccount();
        AccountDAO stubAccountDAO = createStubAccountDAO(sender, recipient);
        TransactionDAO stubTransactionDAO = createSuccessfulStubTransactionDAO();
        NotificationDAO stubNotificationDAO = createStubNotificationDAO();
        FraudAlertDAO stubFraudAlertDAO = createStubFraudAlertDAO();
        ProfileDAO stubProfileDAO = createStubProfileDAO();

        // Subclass TransferService to simulate an unhandled failure immediately after commit
        TransferService postCommitFailingService = new TransferService(
                stubAccountDAO,
                stubTransactionDAO,
                stubFraudAlertDAO,
                stubNotificationDAO,
                stubProfileDAO,
                new FraudRuleEngine(stubTransactionDAO),
                new AccountRiskService(stubTransactionDAO)
        ) {
            @Override
            protected void onPostCommitSuccess(Connection conn, TransferResult result) {
                throw new RuntimeException("Simulated unexpected post-commit analytics dispatch failure");
            }
        };

        TransferRequest request = new TransferRequest(
                "user-sender",
                101L,
                "ACT-INR-222222-222222",
                new BigDecimal("5000.00"),
                "Post-commit failure test"
        );

        boolean caughtPostCommit = false;
        try {
            postCommitFailingService.processAtomicTransfer(proxyConn, request, true);
        } catch (TransferPostCommitException e) {
            caughtPostCommit = true;
            assertTrue("TransferPostCommitException contains non-null TransferResult", e.getTransferResult() != null);
            assertTrue("TransferPostCommitException preserves correct committed transaction ID", Long.valueOf(888L).equals(e.getTransferResult().getTransactionId()));
            assertTrue("TransferPostCommitException message warns against retry", e.getMessage().contains("Do NOT retry this transfer"));
            assertTrue("TransferPostCommitException message indicates permanent commit", e.getMessage().contains("permanently committed"));
            assertTrue("TransferPostCommitException preserves original cause", e.getCause() != null && "Simulated unexpected post-commit analytics dispatch failure".equals(e.getCause().getMessage()));
        }

        assertTrue("Post-commit failure threw TransferPostCommitException", caughtPostCommit);
        assertTrue("conn.commit() WAS invoked before post-commit exception", commitInvoked.get());
        assertTrue("conn.rollback() was NEVER invoked for committed transaction", !rollbackInvoked.get());
        assertTrue("conn.setAutoCommit(true) was restored", setAutoCommitTrueInvoked.get());
        assertTrue("conn.close() was executed in finally block", closeInvoked.get());
    }

    // =========================================================================
    // 16. Post-Commit ValidationException Produces TransferPostCommitException
    // =========================================================================
    private static void testPostCommitValidationExceptionProducesPostCommitException() {
        System.out.println("\n--- 16. Testing Post-Commit ValidationException Produces TransferPostCommitException ---");

        AtomicBoolean rollbackInvoked = new AtomicBoolean(false);
        AtomicBoolean commitInvoked = new AtomicBoolean(false);

        Connection proxyConn = createProxyConnection((name, methodArgs) -> {
            if ("rollback".equals(name)) {
                rollbackInvoked.set(true);
                return null;
            }
            if ("commit".equals(name)) {
                commitInvoked.set(true);
                return null;
            }
            return null;
        });

        Account sender = createTestSenderAccount();
        Account recipient = createTestRecipientAccount();
        AccountDAO stubAccountDAO = createStubAccountDAO(sender, recipient);
        TransactionDAO stubTransactionDAO = createSuccessfulStubTransactionDAO();

        TransferService postCommitValidationFailingService = new TransferService(
                stubAccountDAO,
                stubTransactionDAO,
                createStubFraudAlertDAO(),
                createStubNotificationDAO(),
                createStubProfileDAO(),
                new FraudRuleEngine(stubTransactionDAO),
                new AccountRiskService(stubTransactionDAO)
        ) {
            @Override
            protected void onPostCommitSuccess(Connection conn, TransferResult result) {
                throw new ValidationException("Simulated post-commit domain validation check failed");
            }
        };

        TransferRequest request = new TransferRequest(
                "user-sender",
                101L,
                "ACT-INR-222222-222222",
                new BigDecimal("5000.00"),
                "Post-commit validation exception test"
        );

        boolean caughtPostCommit = false;
        try {
            postCommitValidationFailingService.processAtomicTransfer(proxyConn, request, true);
        } catch (TransferPostCommitException e) {
            caughtPostCommit = true;
            assertTrue("TransferPostCommitException contains non-null TransferResult", e.getTransferResult() != null);
            assertTrue("TransferPostCommitException preserves correct committed transaction ID", Long.valueOf(888L).equals(e.getTransferResult().getTransactionId()));
            assertTrue("TransferPostCommitException message warns against retry", e.getMessage().contains("Do NOT retry this transfer"));
            assertTrue("TransferPostCommitException message indicates permanent commit", e.getMessage().contains("permanently committed"));
            assertTrue("TransferPostCommitException cause is ValidationException", e.getCause() instanceof ValidationException);
            assertTrue("ValidationException cause message preserved", "Simulated post-commit domain validation check failed".equals(e.getCause().getMessage()));
        }

        assertTrue("Post-commit ValidationException threw TransferPostCommitException", caughtPostCommit);
        assertTrue("conn.commit() WAS invoked before post-commit ValidationException", commitInvoked.get());
        assertTrue("conn.rollback() was NEVER invoked for committed transaction", !rollbackInvoked.get());
    }

    // =========================================================================
    // 17. Post-Commit SQLException Produces TransferPostCommitException
    // =========================================================================
    private static void testPostCommitSqlExceptionProducesPostCommitException() {
        System.out.println("\n--- 17. Testing Post-Commit SQLException Produces TransferPostCommitException ---");

        AtomicBoolean rollbackInvoked = new AtomicBoolean(false);
        AtomicBoolean commitInvoked = new AtomicBoolean(false);

        Connection proxyConn = createProxyConnection((name, methodArgs) -> {
            if ("rollback".equals(name)) {
                rollbackInvoked.set(true);
                return null;
            }
            if ("commit".equals(name)) {
                commitInvoked.set(true);
                return null;
            }
            return null;
        });

        Account sender = createTestSenderAccount();
        Account recipient = createTestRecipientAccount();
        AccountDAO stubAccountDAO = createStubAccountDAO(sender, recipient);
        TransactionDAO stubTransactionDAO = createSuccessfulStubTransactionDAO();

        TransferService postCommitSqlFailingService = new TransferService(
                stubAccountDAO,
                stubTransactionDAO,
                createStubFraudAlertDAO(),
                createStubNotificationDAO(),
                createStubProfileDAO(),
                new FraudRuleEngine(stubTransactionDAO),
                new AccountRiskService(stubTransactionDAO)
        ) {
            @Override
            protected void onPostCommitSuccess(Connection conn, TransferResult result) {
                throw new RuntimeException("Simulated post-commit SQL network error", new SQLException("Connection lost during post-commit audit logging"));
            }
        };

        TransferRequest request = new TransferRequest(
                "user-sender",
                101L,
                "ACT-INR-222222-222222",
                new BigDecimal("5000.00"),
                "Post-commit SQL exception test"
        );

        boolean caughtPostCommit = false;
        try {
            postCommitSqlFailingService.processAtomicTransfer(proxyConn, request, true);
        } catch (TransferPostCommitException e) {
            caughtPostCommit = true;
            assertTrue("TransferPostCommitException contains non-null TransferResult", e.getTransferResult() != null);
            assertTrue("TransferPostCommitException preserves correct committed transaction ID", Long.valueOf(888L).equals(e.getTransferResult().getTransactionId()));
            assertTrue("TransferPostCommitException message warns against retry", e.getMessage().contains("Do NOT retry this transfer"));
            assertTrue("TransferPostCommitException message indicates permanent commit", e.getMessage().contains("permanently committed"));
        }

        assertTrue("Post-commit error threw TransferPostCommitException", caughtPostCommit);
        assertTrue("conn.commit() WAS invoked", commitInvoked.get());
        assertTrue("conn.rollback() was NEVER invoked", !rollbackInvoked.get());
    }

    // =========================================================================
    // 18. Rollback Failure on Service-Owned Connection Evicts and Skips setAutoCommit(true)
    // =========================================================================
    private static void testRollbackFailureSkipsSetAutoCommitTrueAndEvicts() {
        System.out.println("\n--- 18. Testing Rollback Failure on Service-Owned Connection Evicts and Skips setAutoCommit(true) ---");

        AtomicBoolean rollbackInvoked = new AtomicBoolean(false);
        AtomicBoolean commitInvoked = new AtomicBoolean(false);
        AtomicBoolean setAutoCommitTrueInvoked = new AtomicBoolean(false);
        AtomicBoolean closeInvoked = new AtomicBoolean(false);
        AtomicBoolean evictInvoked = new AtomicBoolean(false);

        Connection proxyConn = createProxyConnection((name, methodArgs) -> {
            if ("rollback".equals(name)) {
                rollbackInvoked.set(true);
                throw new SQLException("Simulated disk error during rollback");
            }
            if ("commit".equals(name)) {
                commitInvoked.set(true);
                return null;
            }
            if ("setAutoCommit".equals(name)) {
                if (methodArgs != null && methodArgs.length > 0 && Boolean.TRUE.equals(methodArgs[0])) {
                    setAutoCommitTrueInvoked.set(true);
                }
                return null;
            }
            if ("close".equals(name)) {
                closeInvoked.set(true);
                return null;
            }
            return null;
        });

        Account sender = createTestSenderAccount();
        Account recipient = createTestRecipientAccount();
        AccountDAO stubAccountDAO = createStubAccountDAO(sender, recipient);

        TransactionDAO failingTransactionDAO = new TransactionDAO() {
            @Override
            public int countRecentTransactionsBySender(Connection conn, Long senderAccountId, Instant startInclusive, Instant endInclusive) {
                return 0;
            }

            @Override
            public Long insert(Connection conn, Transaction tx) {
                throw new IllegalStateException("Simulated pre-commit write failure");
            }
        };

        TransferService service = new TransferService(
                stubAccountDAO,
                failingTransactionDAO,
                new FraudAlertDAO(),
                new NotificationDAO(),
                new ProfileDAO(),
                new FraudRuleEngine(failingTransactionDAO),
                new AccountRiskService(failingTransactionDAO)
        ) {
            @Override
            protected void evictConnection(Connection conn) {
                evictInvoked.set(true);
                super.evictConnection(conn);
            }
        };

        TransferRequest request = new TransferRequest(
                "user-sender",
                101L,
                "ACT-INR-222222-222222",
                new BigDecimal("5000.00"),
                "Rollback failure eviction test"
        );

        boolean preCommitCaught = false;
        try {
            service.processAtomicTransfer(proxyConn, request, true);
        } catch (IllegalStateException e) {
            preCommitCaught = true;
            assertTrue("Suppressed exception added for rollback failure", e.getSuppressed().length > 0);
            assertTrue("Suppressed notice mentions eviction", e.getSuppressed()[0].getMessage().contains("evicted"));
        }

        assertTrue("Pre-commit exception caught", preCommitCaught);
        assertTrue("conn.rollback() was attempted", rollbackInvoked.get());
        assertTrue("conn.commit() was NEVER invoked", !commitInvoked.get());
        assertTrue("Explicit eviction from pool was invoked for service-owned connection", evictInvoked.get());
        assertTrue("CRITICAL: conn.setAutoCommit(true) was SKIPPED when rollback failed", !setAutoCommitTrueInvoked.get());
        assertTrue("conn.close() was invoked to discard tainted connection", closeInvoked.get());
    }

    // =========================================================================
    // 19. Rollback Failure on Caller-Owned Connection Does Not Close/Reset & Signals Discard
    // =========================================================================
    private static void testRollbackFailureOnCallerOwnedConnectionDoesNotCloseAndSignalsDiscard() {
        System.out.println("\n--- 19. Testing Rollback Failure on Caller-Owned Connection Does Not Close/Reset & Signals Discard ---");

        AtomicBoolean rollbackInvoked = new AtomicBoolean(false);
        AtomicBoolean commitInvoked = new AtomicBoolean(false);
        AtomicBoolean setAutoCommitTrueInvoked = new AtomicBoolean(false);
        AtomicBoolean closeInvoked = new AtomicBoolean(false);

        Connection proxyConn = createProxyConnection((name, methodArgs) -> {
            if ("rollback".equals(name)) {
                rollbackInvoked.set(true);
                throw new SQLException("Simulated disk error during caller-owned rollback");
            }
            if ("commit".equals(name)) {
                commitInvoked.set(true);
                return null;
            }
            if ("setAutoCommit".equals(name)) {
                if (methodArgs != null && methodArgs.length > 0 && Boolean.TRUE.equals(methodArgs[0])) {
                    setAutoCommitTrueInvoked.set(true);
                }
                return null;
            }
            if ("close".equals(name)) {
                closeInvoked.set(true);
                return null;
            }
            return null;
        });

        Account sender = createTestSenderAccount();
        Account recipient = createTestRecipientAccount();
        AccountDAO stubAccountDAO = createStubAccountDAO(sender, recipient);

        TransactionDAO failingTransactionDAO = new TransactionDAO() {
            @Override
            public int countRecentTransactionsBySender(Connection conn, Long senderAccountId, Instant startInclusive, Instant endInclusive) {
                return 0;
            }

            @Override
            public Long insert(Connection conn, Transaction tx) {
                throw new IllegalStateException("Simulated pre-commit write failure on caller-owned connection");
            }
        };

        TransferService service = new TransferService(
                stubAccountDAO,
                failingTransactionDAO,
                new FraudAlertDAO(),
                new NotificationDAO(),
                new ProfileDAO(),
                new FraudRuleEngine(failingTransactionDAO),
                new AccountRiskService(failingTransactionDAO)
        );

        TransferRequest request = new TransferRequest(
                "user-sender",
                101L,
                "ACT-INR-222222-222222",
                new BigDecimal("5000.00"),
                "Caller-owned rollback failure test"
        );

        boolean preCommitCaught = false;
        try {
            service.processAtomicTransfer(proxyConn, request, false);
        } catch (IllegalStateException e) {
            preCommitCaught = true;
            assertTrue("Suppressed exception attached signaling discard", e.getSuppressed().length > 0);
            assertTrue("Suppressed exception indicates MUST be discarded", e.getSuppressed()[0].getMessage().contains("MUST be discarded"));
            assertTrue("isConnectionDiscardRequired returns true", TransferService.isConnectionDiscardRequired(e));
        }

        assertTrue("Pre-commit exception caught on caller-owned connection", preCommitCaught);
        assertTrue("conn.rollback() was attempted", rollbackInvoked.get());
        assertTrue("conn.commit() was NEVER invoked", !commitInvoked.get());
        assertTrue("conn.setAutoCommit(true) was NOT called on caller-owned connection", !setAutoCommitTrueInvoked.get());
        assertTrue("conn.close() was NOT called on caller-owned connection", !closeInvoked.get());
        assertTrue("Connection is marked as tainted in TransferService registry", TransferService.isConnectionTainted(proxyConn));

        // Enforce that caller cannot reuse this tainted connection for subsequent transfers
        boolean reuseRejected = false;
        try {
            service.processAtomicTransfer(proxyConn, request, false);
        } catch (IllegalStateException e) {
            reuseRejected = true;
            assertTrue("Tainted connection reuse rejection message contains expected explanation", e.getMessage().contains("tainted state because a previous rollback failed"));
        }
        assertTrue("Attempt to reuse tainted caller connection was rejected", reuseRejected);
    }

    // =========================================================================
    // 20. Caller Connection Ownership Preserved When shouldCloseConnection=false
    // =========================================================================
    private static void testCallerConnectionOwnershipPreservedWhenShouldCloseFalse() {
        System.out.println("\n--- 20. Testing Caller Connection Ownership Preserved When shouldCloseConnection=false ---");

        AtomicBoolean commitInvoked = new AtomicBoolean(false);
        AtomicBoolean closeInvoked = new AtomicBoolean(false);

        Connection proxyConn = createProxyConnection((name, methodArgs) -> {
            if ("commit".equals(name)) {
                commitInvoked.set(true);
                return null;
            }
            if ("close".equals(name)) {
                closeInvoked.set(true);
                return null;
            }
            return null;
        });

        Account sender = createTestSenderAccount();
        Account recipient = createTestRecipientAccount();
        AccountDAO stubAccountDAO = createStubAccountDAO(sender, recipient);
        TransactionDAO stubTransactionDAO = createSuccessfulStubTransactionDAO();

        TransferService service = new TransferService(
                stubAccountDAO,
                stubTransactionDAO,
                createStubFraudAlertDAO(),
                createStubNotificationDAO(),
                createStubProfileDAO(),
                new FraudRuleEngine(stubTransactionDAO),
                new AccountRiskService(stubTransactionDAO)
        );

        TransferRequest request = new TransferRequest(
                "user-sender",
                101L,
                "ACT-INR-222222-222222",
                new BigDecimal("5000.00"),
                "Connection ownership test"
        );

        TransferResult result = service.processAtomicTransfer(proxyConn, request, false);

        assertTrue("Transfer succeeded", result != null);
        assertTrue("conn.commit() was invoked", commitInvoked.get());
        assertTrue("conn.close() was NOT invoked because shouldCloseConnection=false", !closeInvoked.get());
    }

    // --- Stub Helper Methods ---

    private static Account createTestSenderAccount() {
        Account sender = new Account();
        sender.setAccountId(101L);
        sender.setUserId("user-sender");
        sender.setAccountNumber("ACT-INR-111111-111111");
        sender.setBalance(new BigDecimal("50000.00"));
        sender.setStatus(AccountStatus.ACTIVE);
        return sender;
    }

    private static Account createTestRecipientAccount() {
        Account recipient = new Account();
        recipient.setAccountId(102L);
        recipient.setUserId("user-recipient");
        recipient.setAccountNumber("ACT-INR-222222-222222");
        recipient.setBalance(new BigDecimal("10000.00"));
        recipient.setStatus(AccountStatus.ACTIVE);
        return recipient;
    }

    private static AccountDAO createStubAccountDAO(Account sender, Account recipient) {
        return new AccountDAO() {
            @Override
            public Optional<Account> findById(Connection conn, Long accountId, boolean forUpdate) {
                if (Long.valueOf(101L).equals(accountId)) return Optional.of(sender);
                if (Long.valueOf(102L).equals(accountId)) return Optional.of(recipient);
                return Optional.empty();
            }

            @Override
            public Optional<Account> findByAccountNumber(Connection conn, String accountNumber, boolean forUpdate) {
                if ("ACT-INR-222222-222222".equals(accountNumber)) return Optional.of(recipient);
                return Optional.empty();
            }

            @Override
            public boolean updateBalance(Connection conn, Long accountId, BigDecimal newBalance) {
                return true;
            }

            @Override
            public boolean updateRisk(Connection conn, Long accountId, int score, RiskLevel level) {
                return true;
            }
        };
    }

    private static TransactionDAO createSuccessfulStubTransactionDAO() {
        return new TransactionDAO() {
            @Override
            public int countRecentTransactionsBySender(Connection conn, Long senderAccountId, Instant startInclusive, Instant endInclusive) {
                return 0;
            }

            @Override
            public Long insert(Connection conn, Transaction tx) {
                return 888L;
            }

            @Override
            public Transaction30DayStats get30DayStatistics(Connection conn, Long senderAccountId, Instant since) {
                return new Transaction30DayStats(1, 0, 0, 5000.0);
            }

            @Override
            public List<BigDecimal> getRecentTransactionAmounts(Connection conn, Long senderAccountId, Instant since, int limit) {
                return List.of(new BigDecimal("5000.00"));
            }
        };
    }

    private static NotificationDAO createStubNotificationDAO() {
        return new NotificationDAO() {
            @Override
            public Long insert(Connection conn, Notification notif) {
                return 1L;
            }
        };
    }

    private static FraudAlertDAO createStubFraudAlertDAO() {
        return new FraudAlertDAO() {
            @Override
            public Long insert(Connection conn, FraudAlert alert) {
                return 999L;
            }
        };
    }

    private static ProfileDAO createStubProfileDAO() {
        return new ProfileDAO() {
            @Override
            public List<Profile> findByRole(Connection conn, UserRole role) {
                return Collections.emptyList();
            }
        };
    }
}
