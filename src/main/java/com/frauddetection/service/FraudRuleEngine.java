package com.frauddetection.service;

import com.frauddetection.dao.TransactionDAO;
import com.frauddetection.model.enums.RiskLevel;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.math.BigDecimal;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Transaction Fraud Detection Scoring Engine.
 * Evaluates approved heuristic rules to calculate real-time transaction risk scores:
 * <ul>
 *   <li>RULE_HIGH_AMOUNT: Transfer amount >= ₹50,000 (+40 points)</li>
 *   <li>RULE_ABNORMAL_HOURS: Timestamp falls in abnormal window [23:00 - 05:00) IST (+30 points)</li>
 *   <li>RULE_VELOCITY_BURST: >= 3 previous sender transactions in preceding 10 minutes (+35 points)</li>
 * </ul>
 * Scores are capped at 100 and classified into LOW (0-29), MEDIUM (30-59), and HIGH (60-100).
 * Flagged rules are serialised as JSON for administrator-only inspection.
 */
public class FraudRuleEngine {

    private static final Logger logger = LoggerFactory.getLogger(FraudRuleEngine.class);

    public static final ZoneId IST_ZONE = ZoneId.of("Asia/Kolkata");
    public static final BigDecimal HIGH_AMOUNT_THRESHOLD = new BigDecimal("50000.00");
    public static final int ABNORMAL_HOURS_START = 23; // 11:00 PM
    public static final int ABNORMAL_HOURS_END = 5;    // 05:00 AM (exclusive)
    public static final int VELOCITY_WINDOW_MINUTES = 10;
    public static final int VELOCITY_BURST_THRESHOLD = 3;

    public static final int WEIGHT_HIGH_AMOUNT = 40;
    public static final int WEIGHT_ABNORMAL_HOURS = 30;
    public static final int WEIGHT_VELOCITY_BURST = 35;

    private final TransactionDAO transactionDAO;

    public FraudRuleEngine() {
        this(new TransactionDAO());
    }

    public FraudRuleEngine(TransactionDAO transactionDAO) {
        this.transactionDAO = transactionDAO;
    }

    /**
     * Rule match detail record.
     */
    public record RuleMatch(String ruleId, String name, int weight, String details) {
        public String toJson() {
            return String.format("{\"rule_id\":\"%s\",\"name\":\"%s\",\"weight\":%d,\"details\":\"%s\"}",
                    ruleId, escapeJson(name), weight, escapeJson(details));
        }

        private static String escapeJson(String raw) {
            if (raw == null) return "";
            return raw.replace("\\", "\\\\").replace("\"", "\\\"");
        }
    }

    /**
     * Scoring output containing the final score, classified risk level, and JSON representation.
     */
    public record ScoringResult(
            int riskScore,
            RiskLevel riskLevel,
            List<RuleMatch> triggeredRules,
            String flaggedRulesJson
    ) {}

    /**
     * Evaluates transaction risk using a live JDBC connection to count previous transactions.
     */
    public ScoringResult evaluate(Connection conn, Long senderAccountId, BigDecimal amount, Instant timestamp) throws SQLException {
        Instant windowStart = timestamp.minus(Duration.ofMinutes(VELOCITY_WINDOW_MINUTES));
        int previousTxCount = transactionDAO.countRecentTransactionsBySender(conn, senderAccountId, windowStart, timestamp);
        return evaluate(amount, timestamp, previousTxCount);
    }

    /**
     * Pure scoring evaluation logic.
     * Evaluates heuristic criteria deterministically without side effects or database dependencies.
     *
     * @param amount the transfer amount in INR
     * @param timestamp the UTC timestamp of the transaction
     * @param previous10MinCount previous transactions from the sender in the past 10 minutes (excluding current)
     * @return immutable ScoringResult
     */
    public ScoringResult evaluate(BigDecimal amount, Instant timestamp, int previous10MinCount) {
        if (amount == null || timestamp == null) {
            throw new IllegalArgumentException("Amount and timestamp must not be null for fraud evaluation.");
        }

        List<RuleMatch> matches = new ArrayList<>();
        int rawScore = 0;

        // Rule 1: High Amount (>= ₹50,000)
        if (amount.compareTo(HIGH_AMOUNT_THRESHOLD) >= 0) {
            RuleMatch match = new RuleMatch(
                    "RULE_HIGH_AMOUNT",
                    "High Transfer Amount",
                    WEIGHT_HIGH_AMOUNT,
                    String.format("Amount INR %s >= threshold INR %s", amount.toPlainString(), HIGH_AMOUNT_THRESHOLD.toPlainString())
            );
            matches.add(match);
            rawScore += WEIGHT_HIGH_AMOUNT;
        }

        // Rule 2: Abnormal Hours in Asia/Kolkata [23:00 - 05:00)
        ZonedDateTime istTime = timestamp.atZone(IST_ZONE);
        int hour = istTime.getHour();
        if (hour >= ABNORMAL_HOURS_START || hour < ABNORMAL_HOURS_END) {
            RuleMatch match = new RuleMatch(
                    "RULE_ABNORMAL_HOURS",
                    "Abnormal Hours Activity",
                    WEIGHT_ABNORMAL_HOURS,
                    String.format("Transaction at %02d:%02d IST falls in abnormal window [23:00 - 05:00)", hour, istTime.getMinute())
            );
            matches.add(match);
            rawScore += WEIGHT_ABNORMAL_HOURS;
        }

        // Rule 3: Velocity Burst (>= 3 previous sender transactions in preceding 10 minutes)
        if (previous10MinCount >= VELOCITY_BURST_THRESHOLD) {
            RuleMatch match = new RuleMatch(
                    "RULE_VELOCITY_BURST",
                    "Rapid Velocity Burst",
                    WEIGHT_VELOCITY_BURST,
                    String.format("%d previous transactions from sender in preceding 10-minute window", previous10MinCount)
            );
            matches.add(match);
            rawScore += WEIGHT_VELOCITY_BURST;
        }

        // Cap final risk score at 100
        int finalScore = Math.min(100, Math.max(0, rawScore));
        RiskLevel level = classifyRiskLevel(finalScore);
        String json = formatJson(matches);

        logger.debug("Evaluated fraud risk: amount={}, IST hour={}, velocityCount={}, score={}, level={}, rulesTriggered={}",
                amount, hour, previous10MinCount, finalScore, level, matches.size());

        return new ScoringResult(finalScore, level, Collections.unmodifiableList(matches), json);
    }

    public static RiskLevel classifyRiskLevel(int score) {
        if (score <= 29) {
            return RiskLevel.LOW;
        } else if (score <= 59) {
            return RiskLevel.MEDIUM;
        } else {
            return RiskLevel.HIGH;
        }
    }

    private static String formatJson(List<RuleMatch> matches) {
        if (matches.isEmpty()) {
            return "[]";
        }
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < matches.size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append(matches.get(i).toJson());
        }
        sb.append("]");
        return sb.toString();
    }
}

