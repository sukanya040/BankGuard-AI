package com.frauddetection.dao;

import com.frauddetection.config.DatabaseConfig;
import com.frauddetection.model.Transaction;
import com.frauddetection.model.enums.ReviewStatus;
import com.frauddetection.model.enums.RiskLevel;
import com.frauddetection.model.enums.TransactionChannel;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.math.BigDecimal;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Data Access Object for 'transactions' table.
 * Preserves initial risk immutability and supports velocity burst counting and forensic review updates.
 */
public class TransactionDAO {

    private static final Logger logger = LoggerFactory.getLogger(TransactionDAO.class);

    private static final String COLUMNS = 
            "transaction_id, sender_account_id, recipient_account_id, amount, currency, " +
            "transaction_type, channel, initial_risk_score, current_risk_score, " +
            "initial_risk_level, current_risk_level, flagged_rules, review_status, " +
            "reviewed_by, reviewed_at, transaction_timestamp";

    private static final String SELECT_BY_ID = 
            "SELECT " + COLUMNS + " FROM transactions WHERE transaction_id = ?";

    private static final String SELECT_BY_ACCOUNT_ID = 
            "SELECT " + COLUMNS + " FROM transactions " +
            "WHERE sender_account_id = ? OR recipient_account_id = ? " +
            "ORDER BY transaction_timestamp DESC LIMIT ?";

    private static final String SELECT_BY_SENDER_ID = 
            "SELECT " + COLUMNS + " FROM transactions WHERE sender_account_id = ? ORDER BY transaction_timestamp DESC LIMIT ?";

    private static final String SELECT_PENDING_OR_FLAGGED = 
            "SELECT " + COLUMNS + " FROM transactions " +
            "WHERE review_status IN ('PENDING', 'UNDER_INVESTIGATION', 'ESCALATED') " +
            "ORDER BY transaction_timestamp DESC";

    private static final String COUNT_RECENT_BY_SENDER = 
            "SELECT COUNT(*) FROM transactions " +
            "WHERE sender_account_id = ? AND transaction_timestamp >= ? AND transaction_timestamp <= ?";

    private static final String SELECT_30D_STATS = 
            "SELECT COUNT(*) AS total_count, " +
            "SUM(CASE WHEN initial_risk_level = 'MEDIUM' THEN 1 ELSE 0 END) AS med_count, " +
            "SUM(CASE WHEN initial_risk_level = 'HIGH' THEN 1 ELSE 0 END) AS high_count, " +
            "COALESCE(AVG(amount), 0.0) AS avg_amt " +
            "FROM transactions " +
            "WHERE sender_account_id = ? AND transaction_timestamp >= ?";

    private static final String SELECT_RECENT_AMOUNTS = 
            "SELECT amount FROM transactions " +
            "WHERE sender_account_id = ? AND transaction_timestamp >= ? " +
            "ORDER BY transaction_timestamp DESC LIMIT ?";

    private static final String INSERT_SQL = 
            "INSERT INTO transactions (" +
            "  sender_account_id, recipient_account_id, amount, currency, transaction_type, channel, " +
            "  initial_risk_score, current_risk_score, initial_risk_level, current_risk_level, " +
            "  flagged_rules, review_status, reviewed_by, reviewed_at, transaction_timestamp" +
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

    private static final String UPDATE_REVIEW_SQL = 
            "UPDATE transactions " +
            "SET review_status = ?, current_risk_score = ?, current_risk_level = ?, reviewed_by = ?, reviewed_at = ? " +
            "WHERE transaction_id = ?";

    public Optional<Transaction> findById(Long transactionId) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return findById(conn, transactionId, false);
        }
    }

    public Optional<Transaction> findById(Connection conn, Long transactionId, boolean forUpdate) throws SQLException {
        String sql = forUpdate ? SELECT_BY_ID + " FOR UPDATE" : SELECT_BY_ID;
        try (PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setLong(1, transactionId);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(mapRow(rs));
                }
            }
        }
        return Optional.empty();
    }

    public List<Transaction> findByAccountId(Long accountId, int limit) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return findByAccountId(conn, accountId, limit);
        }
    }

    public List<Transaction> findByAccountId(Connection conn, Long accountId, int limit) throws SQLException {
        List<Transaction> list = new ArrayList<>();
        try (PreparedStatement stmt = conn.prepareStatement(SELECT_BY_ACCOUNT_ID)) {
            stmt.setLong(1, accountId);
            stmt.setLong(2, accountId);
            stmt.setInt(3, limit > 0 ? limit : 50);
            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    list.add(mapRow(rs));
                }
            }
        }
        return list;
    }

    public List<Transaction> findBySenderAccountId(Long senderAccountId, int limit) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return findBySenderAccountId(conn, senderAccountId, limit);
        }
    }

    public List<Transaction> findBySenderAccountId(Connection conn, Long senderAccountId, int limit) throws SQLException {
        List<Transaction> list = new ArrayList<>();
        try (PreparedStatement stmt = conn.prepareStatement(SELECT_BY_SENDER_ID)) {
            stmt.setLong(1, senderAccountId);
            stmt.setInt(2, limit > 0 ? limit : 50);
            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    list.add(mapRow(rs));
                }
            }
        }
        return list;
    }

    public List<Transaction> findPendingOrFlagged() throws SQLException {
        List<Transaction> list = new ArrayList<>();
        try (Connection conn = DatabaseConfig.getConnection();
             PreparedStatement stmt = conn.prepareStatement(SELECT_PENDING_OR_FLAGGED);
             ResultSet rs = stmt.executeQuery()) {
            while (rs.next()) {
                list.add(mapRow(rs));
            }
        }
        return list;
    }

    public int countTotal() throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection();
             PreparedStatement stmt = conn.prepareStatement("SELECT COUNT(*) FROM transactions");
             ResultSet rs = stmt.executeQuery()) {
            if (rs.next()) {
                return rs.getInt(1);
            }
        }
        return 0;
    }

    public int countByRiskLevel(RiskLevel level) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection();
             PreparedStatement stmt = conn.prepareStatement("SELECT COUNT(*) FROM transactions WHERE current_risk_level = ?")) {
            stmt.setString(1, level != null ? level.name() : RiskLevel.HIGH.name());
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return rs.getInt(1);
                }
            }
        }
        return 0;
    }

    public int countByReviewStatus(ReviewStatus status) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return countByReviewStatus(conn, status);
        }
    }

    public int countByReviewStatus(Connection conn, ReviewStatus status) throws SQLException {
        try (PreparedStatement stmt = conn.prepareStatement("SELECT COUNT(*) FROM transactions WHERE review_status = ?")) {
            stmt.setString(1, status != null ? status.name() : ReviewStatus.PENDING.name());
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return rs.getInt(1);
                }
            }
        }
        return 0;
    }

    /**
     * Counts previous transactions from the sender account in the time window [startInclusive, endInclusive].
     * Executed before inserting the current transaction so the current transaction does not count itself.
     */
    public int countRecentTransactionsBySender(Long senderAccountId, Instant startInclusive, Instant endInclusive) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return countRecentTransactionsBySender(conn, senderAccountId, startInclusive, endInclusive);
        }
    }

    public int countRecentTransactionsBySender(Connection conn, Long senderAccountId, Instant startInclusive, Instant endInclusive) throws SQLException {
        try (PreparedStatement stmt = conn.prepareStatement(COUNT_RECENT_BY_SENDER)) {
            stmt.setLong(1, senderAccountId);
            stmt.setTimestamp(2, Timestamp.from(startInclusive));
            stmt.setTimestamp(3, Timestamp.from(endInclusive));
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return rs.getInt(1);
                }
            }
        }
        return 0;
    }

    public Long insert(Transaction tx) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return insert(conn, tx);
        }
    }

    public Long insert(Connection conn, Transaction tx) throws SQLException {
        try (PreparedStatement stmt = conn.prepareStatement(INSERT_SQL, Statement.RETURN_GENERATED_KEYS)) {
            stmt.setLong(1, tx.getSenderAccountId());
            stmt.setLong(2, tx.getRecipientAccountId());
            stmt.setBigDecimal(3, tx.getAmount());
            stmt.setString(4, tx.getCurrency() != null ? tx.getCurrency() : Transaction.DEFAULT_CURRENCY);
            stmt.setString(5, tx.getTransactionType() != null ? tx.getTransactionType() : Transaction.DEFAULT_TRANSACTION_TYPE);
            stmt.setString(6, tx.getChannel() != null ? tx.getChannel().name() : TransactionChannel.ONLINE_BANKING.name());
            stmt.setInt(7, tx.getInitialRiskScore());
            stmt.setInt(8, tx.getCurrentRiskScore());
            stmt.setString(9, tx.getInitialRiskLevel() != null ? tx.getInitialRiskLevel().name() : RiskLevel.LOW.name());
            stmt.setString(10, tx.getCurrentRiskLevel() != null ? tx.getCurrentRiskLevel().name() : RiskLevel.LOW.name());
            stmt.setString(11, tx.getFlaggedRules());
            stmt.setString(12, tx.getReviewStatus() != null ? tx.getReviewStatus().name() : ReviewStatus.PENDING.name());
            stmt.setString(13, tx.getReviewedBy());
            stmt.setTimestamp(14, tx.getReviewedAt() != null ? Timestamp.from(tx.getReviewedAt()) : null);
            stmt.setTimestamp(15, tx.getTransactionTimestamp() != null ? Timestamp.from(tx.getTransactionTimestamp()) : new Timestamp(System.currentTimeMillis()));

            stmt.executeUpdate();
            try (ResultSet generatedKeys = stmt.getGeneratedKeys()) {
                if (generatedKeys.next()) {
                    Long generatedId = generatedKeys.getLong(1);
                    tx.setTransactionId(generatedId);
                    return generatedId;
                }
            }
        }
        return null;
    }

    public boolean updateReview(Connection conn, Long transactionId, ReviewStatus reviewStatus, 
                                int currentRiskScore, RiskLevel currentRiskLevel, 
                                String reviewedBy, Instant reviewedAt) throws SQLException {
        try (PreparedStatement stmt = conn.prepareStatement(UPDATE_REVIEW_SQL)) {
            stmt.setString(1, reviewStatus.name());
            stmt.setInt(2, currentRiskScore);
            stmt.setString(3, currentRiskLevel.name());
            stmt.setString(4, reviewedBy);
            stmt.setTimestamp(5, Timestamp.from(reviewedAt));
            stmt.setLong(6, transactionId);

            return stmt.executeUpdate() > 0;
        }
    }

    public record Transaction30DayStats(int totalCount, int mediumCount, int highCount, double averageAmount) {}

    public Transaction30DayStats get30DayStatistics(Connection conn, Long senderAccountId, Instant since) throws SQLException {
        try (PreparedStatement stmt = conn.prepareStatement(SELECT_30D_STATS)) {
            stmt.setLong(1, senderAccountId);
            stmt.setTimestamp(2, Timestamp.from(since));
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    int total = rs.getInt("total_count");
                    int med = rs.getInt("med_count");
                    int high = rs.getInt("high_count");
                    double avg = rs.getDouble("avg_amt");
                    return new Transaction30DayStats(total, med, high, avg);
                }
            }
        }
        return new Transaction30DayStats(0, 0, 0, 0.0);
    }

    public List<BigDecimal> getRecentTransactionAmounts(Connection conn, Long senderAccountId, Instant since, int limit) throws SQLException {
        List<BigDecimal> amounts = new ArrayList<>();
        try (PreparedStatement stmt = conn.prepareStatement(SELECT_RECENT_AMOUNTS)) {
            stmt.setLong(1, senderAccountId);
            stmt.setTimestamp(2, Timestamp.from(since));
            stmt.setInt(3, limit > 0 ? limit : 5);
            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    amounts.add(rs.getBigDecimal("amount"));
                }
            }
        }
        return amounts;
    }

    public static Transaction mapRow(ResultSet rs) throws SQLException {
        Transaction tx = new Transaction();
        tx.setTransactionId(rs.getLong("transaction_id"));
        tx.setSenderAccountId(rs.getLong("sender_account_id"));
        tx.setRecipientAccountId(rs.getLong("recipient_account_id"));
        tx.setAmount(rs.getBigDecimal("amount"));
        tx.setCurrency(rs.getString("currency"));
        tx.setTransactionType(rs.getString("transaction_type"));
        tx.setChannel(TransactionChannel.fromString(rs.getString("channel")));
        tx.setInitialRiskScore(rs.getInt("initial_risk_score"));
        tx.setCurrentRiskScore(rs.getInt("current_risk_score"));
        tx.setInitialRiskLevel(RiskLevel.fromString(rs.getString("initial_risk_level")));
        tx.setCurrentRiskLevel(RiskLevel.fromString(rs.getString("current_risk_level")));
        tx.setFlaggedRules(rs.getString("flagged_rules"));
        tx.setReviewStatus(ReviewStatus.fromString(rs.getString("review_status")));
        tx.setReviewedBy(rs.getString("reviewed_by"));

        Timestamp revTs = rs.getTimestamp("reviewed_at");
        if (revTs != null) {
            tx.setReviewedAt(revTs.toInstant());
        }
        Timestamp txTs = rs.getTimestamp("transaction_timestamp");
        if (txTs != null) {
            tx.setTransactionTimestamp(txTs.toInstant());
        }
        return tx;
    }
}

