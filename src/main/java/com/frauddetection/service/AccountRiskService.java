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
import java.util.Collections;
import java.util.List;

/**
 * Account-Level Risk Calculation Service.
 * Implements the approved multi-component weighted heuristic model:
 * <ul>
 *   <li>30-day flagged transaction ratio (Weight: 40%) - evaluates immutable initial_risk_level</li>
 *   <li>1-hour transaction velocity anomaly relative to 30-day hourly expectation (Weight: 30%)</li>
 *   <li>Amount variation using Root Mean Squared Deviation (RMSD) against 30-day mean (Weight: 30%)</li>
 * </ul>
 * Applies the approved sparse-history sample ramp:
 * <pre>
 *   wN = min(1.0, N / 3.0)
 *   N = 0 -> weight 0 (Risk 0, LOW)
 *   N = 1 -> weight 1/3
 *   N = 2 -> weight 2/3
 *   N >= 3 -> weight 1
 * </pre>
 */
public class AccountRiskService {

    private static final Logger logger = LoggerFactory.getLogger(AccountRiskService.class);

    public static final double WEIGHT_FLAGGED_RATIO = 0.40;
    public static final double WEIGHT_VELOCITY_ANOMALY = 0.30;
    public static final double WEIGHT_AMOUNT_VARIATION = 0.30;

    public static final int HISTORY_WINDOW_DAYS = 30;
    public static final int VELOCITY_WINDOW_HOURS = 1;
    public static final double HOURS_IN_30_DAYS = 720.0; // 30 * 24

    private final TransactionDAO transactionDAO;

    public AccountRiskService() {
        this(new TransactionDAO());
    }

    public AccountRiskService(TransactionDAO transactionDAO) {
        this.transactionDAO = transactionDAO;
    }

    /**
     * Account risk calculation result.
     */
    public record AccountRiskResult(
            int score,
            RiskLevel level,
            double flaggedComponent,
            double velocityComponent,
            double amountComponent,
            int totalTransactions
    ) {}

    /**
     * Calculates account-level risk from database records on an active JDBC connection.
     *
     * @param conn active database connection
     * @param accountId the account ID to calculate risk for
     * @return calculated AccountRiskResult
     * @throws SQLException on database error
     */
    public AccountRiskResult calculateAccountRisk(Connection conn, Long accountId) throws SQLException {
        Instant now = Instant.now();
        Instant thirtyDaysAgo = now.minus(Duration.ofDays(HISTORY_WINDOW_DAYS));
        Instant oneHourAgo = now.minus(Duration.ofHours(VELOCITY_WINDOW_HOURS));

        // 1. Fetch 30-day statistics
        TransactionDAO.Transaction30DayStats stats = transactionDAO.get30DayStatistics(conn, accountId, thirtyDaysAgo);

        // 2. Fetch 1-hour count
        int hourlyCount = transactionDAO.countRecentTransactionsBySender(conn, accountId, oneHourAgo, now);

        // 3. Fetch recent amounts (up to 5 recent)
        List<BigDecimal> recentAmounts = stats.totalCount() > 0
                ? transactionDAO.getRecentTransactionAmounts(conn, accountId, thirtyDaysAgo, 5)
                : Collections.emptyList();

        return calculate(stats.totalCount(), stats.mediumCount(), stats.highCount(), hourlyCount, stats.averageAmount(), recentAmounts);
    }

    /**
     * Pure account-level risk calculation.
     * Fully deterministic and independent of database state for robust offline unit testing.
     *
     * @param total30d total transactions from sender in past 30 days
     * @param medCount transactions with initial_risk_level = MEDIUM in past 30 days
     * @param highCount transactions with initial_risk_level = HIGH in past 30 days
     * @param hourlyCount transactions in past 1 hour
     * @param histMean historical average transaction amount in past 30 days
     * @param recentAmounts recent transaction amounts for RMSD calculation (up to 5)
     * @return immutable AccountRiskResult
     */
    public AccountRiskResult calculate(int total30d, int medCount, int highCount, int hourlyCount, double histMean, List<BigDecimal> recentAmounts) {
        // Edge Case: Brand new account with zero transaction history
        if (total30d <= 0) {
            return new AccountRiskResult(0, RiskLevel.LOW, 0.0, 0.0, 0.0, 0);
        }

        // Component 1: 30-day Flagged Ratio Score (Weight: 40%)
        // Evaluates immutable initial_risk_level
        double sFlag = Math.min(100.0, ((medCount + (2.0 * highCount)) / (double) total30d) * 100.0);

        // Component 2: Transaction Velocity Anomaly Score (Weight: 30%)
        double lambdaHourly = (double) total30d / HOURS_IN_30_DAYS;
        double sVel = Math.min(100.0, Math.max(0.0, ((hourlyCount - lambdaHourly) / (lambdaHourly + 1.0)) * 40.0));

        // Component 3: Amount Behaviour & Variation Score (Weight: 30%)
        double sAmt;
        if (histMean <= 0.0) {
            sAmt = 0.0;
        } else if (total30d < 3 || recentAmounts == null || recentAmounts.isEmpty()) {
            sAmt = 10.0; // Baseline variation for sparse history
        } else {
            double sumSquaredDiff = 0.0;
            for (BigDecimal amt : recentAmounts) {
                double val = amt != null ? amt.doubleValue() : 0.0;
                double diff = val - histMean;
                sumSquaredDiff += (diff * diff);
            }
            double rmsd = Math.sqrt(sumSquaredDiff / recentAmounts.size());
            double volRatio = rmsd / Math.max(1.0, histMean);

            if (volRatio <= 0.5) {
                sAmt = 10.0;  // Normal variation (within 50% deviation)
            } else if (volRatio <= 1.5) {
                sAmt = 40.0;  // Moderate variation
            } else if (volRatio <= 3.0) {
                sAmt = 75.0;  // Significant volatility
            } else {
                sAmt = 100.0; // Extreme volatility
            }
        }

        // Raw weighted score
        double rawScore = (WEIGHT_FLAGGED_RATIO * sFlag)
                + (WEIGHT_VELOCITY_ANOMALY * sVel)
                + (WEIGHT_AMOUNT_VARIATION * sAmt);

        // Sparse-history sample ramp: wN = min(1.0, N / 3.0)
        double wN = Math.min(1.0, total30d / 3.0);
        int finalScore = (int) Math.round(wN * rawScore);

        // Clamp to [0, 100]
        finalScore = Math.max(0, Math.min(100, finalScore));
        RiskLevel finalLevel = classifyRiskLevel(finalScore);

        logger.debug("Calculated account risk: N={}, sFlag={}, sVel={}, sAmt={}, raw={}, wN={}, finalScore={}, level={}",
                total30d, sFlag, sVel, sAmt, rawScore, wN, finalScore, finalLevel);

        return new AccountRiskResult(finalScore, finalLevel, sFlag, sVel, sAmt, total30d);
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
}

