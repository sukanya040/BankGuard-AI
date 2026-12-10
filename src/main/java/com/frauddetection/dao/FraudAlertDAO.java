package com.frauddetection.dao;

import com.frauddetection.config.DatabaseConfig;
import com.frauddetection.model.FraudAlert;
import com.frauddetection.model.enums.AlertSeverity;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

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
 * Data Access Object for 'fraud_alerts' table.
 * Enforces resolution consistency constraints and explicit column querying.
 */
public class FraudAlertDAO {

    private static final Logger logger = LoggerFactory.getLogger(FraudAlertDAO.class);

    private static final String COLUMNS = 
            "alert_id, transaction_id, severity, alert_summary, alert_message, " +
            "is_resolved, resolved_by, resolved_at, resolution_notes, unresolved_tx_id, created_at";

    private static final String SELECT_BY_ID = 
            "SELECT " + COLUMNS + " FROM fraud_alerts WHERE alert_id = ?";

    private static final String SELECT_BY_TX_ID = 
            "SELECT " + COLUMNS + " FROM fraud_alerts WHERE transaction_id = ? ORDER BY created_at DESC";

    private static final String SELECT_ALL_UNRESOLVED = 
            "SELECT " + COLUMNS + " FROM fraud_alerts WHERE is_resolved = FALSE ORDER BY created_at DESC";

    private static final String INSERT_SQL = 
            "INSERT INTO fraud_alerts (transaction_id, severity, alert_summary, alert_message, " +
            "is_resolved, resolved_by, resolved_at, resolution_notes, created_at) " +
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";

    private static final String RESOLVE_SQL = 
            "UPDATE fraud_alerts " +
            "SET is_resolved = TRUE, resolved_by = ?, resolved_at = ?, resolution_notes = ? " +
            "WHERE alert_id = ? AND is_resolved = FALSE";

    public Optional<FraudAlert> findById(Long alertId) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection();
             PreparedStatement stmt = conn.prepareStatement(SELECT_BY_ID)) {
            stmt.setLong(1, alertId);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(mapRow(rs));
                }
            }
        }
        return Optional.empty();
    }

    public List<FraudAlert> findByTransactionId(Long transactionId) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return findByTransactionId(conn, transactionId);
        }
    }

    public List<FraudAlert> findByTransactionId(Connection conn, Long transactionId) throws SQLException {
        List<FraudAlert> list = new ArrayList<>();
        try (PreparedStatement stmt = conn.prepareStatement(SELECT_BY_TX_ID)) {
            stmt.setLong(1, transactionId);
            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    list.add(mapRow(rs));
                }
            }
        }
        return list;
    }

    public List<FraudAlert> findAllEnriched(boolean unresolvedOnly, int limit) throws SQLException {
        String sql = "SELECT fa.alert_id, fa.transaction_id, fa.severity, fa.alert_summary, fa.alert_message, " +
                     "       fa.is_resolved, fa.resolved_by, fa.resolved_at, fa.resolution_notes, fa.unresolved_tx_id, fa.created_at, " +
                     "       t.amount, t.current_risk_score, t.current_risk_level, t.review_status, " +
                     "       sa.account_number AS sender_acc, ra.account_number AS recipient_acc " +
                     "FROM fraud_alerts fa " +
                     "JOIN transactions t ON fa.transaction_id = t.transaction_id " +
                     "JOIN accounts sa ON t.sender_account_id = sa.account_id " +
                     "JOIN accounts ra ON t.recipient_account_id = ra.account_id " +
                     "WHERE (? = FALSE OR fa.is_resolved = FALSE) " +
                     "ORDER BY fa.created_at DESC LIMIT ?";

        List<FraudAlert> list = new ArrayList<>();
        try (Connection conn = DatabaseConfig.getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setBoolean(1, unresolvedOnly);
            stmt.setInt(2, limit > 0 ? limit : 100);
            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    FraudAlert alert = mapRow(rs);
                    alert.setAmount(rs.getBigDecimal("amount"));
                    alert.setRiskScore(rs.getInt("current_risk_score"));
                    alert.setRiskLevel(com.frauddetection.model.enums.RiskLevel.fromString(rs.getString("current_risk_level")));
                    alert.setReviewStatus(com.frauddetection.model.enums.ReviewStatus.fromString(rs.getString("review_status")));
                    alert.setSenderAccountNumber(rs.getString("sender_acc"));
                    alert.setRecipientAccountNumber(rs.getString("recipient_acc"));
                    list.add(alert);
                }
            }
        }
        return list;
    }

    public List<FraudAlert> findAllUnresolved() throws SQLException {
        List<FraudAlert> list = new ArrayList<>();
        try (Connection conn = DatabaseConfig.getConnection();
             PreparedStatement stmt = conn.prepareStatement(SELECT_ALL_UNRESOLVED);
             ResultSet rs = stmt.executeQuery()) {
            while (rs.next()) {
                list.add(mapRow(rs));
            }
        }
        return list;
    }

    public int countUnresolved() throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection();
             PreparedStatement stmt = conn.prepareStatement("SELECT COUNT(*) FROM fraud_alerts WHERE is_resolved = FALSE");
             ResultSet rs = stmt.executeQuery()) {
            if (rs.next()) {
                return rs.getInt(1);
            }
        }
        return 0;
    }

    public boolean hasUnresolvedAlert(Long transactionId) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return hasUnresolvedAlert(conn, transactionId);
        }
    }

    public boolean hasUnresolvedAlert(Connection conn, Long transactionId) throws SQLException {
        String sql = "SELECT 1 FROM fraud_alerts WHERE transaction_id = ? AND is_resolved = FALSE LIMIT 1";
        try (PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setLong(1, transactionId);
            try (ResultSet rs = stmt.executeQuery()) {
                return rs.next();
            }
        }
    }

    public List<FraudAlert> findAll(int limit) throws SQLException {
        List<FraudAlert> list = new ArrayList<>();
        try (Connection conn = DatabaseConfig.getConnection();
             PreparedStatement stmt = conn.prepareStatement("SELECT " + COLUMNS + " FROM fraud_alerts ORDER BY created_at DESC LIMIT ?")) {
            stmt.setInt(1, limit > 0 ? limit : 100);
            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    list.add(mapRow(rs));
                }
            }
        }
        return list;
    }

    public Long insert(FraudAlert alert) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return insert(conn, alert);
        }
    }

    public Long insert(Connection conn, FraudAlert alert) throws SQLException {
        try (PreparedStatement stmt = conn.prepareStatement(INSERT_SQL, Statement.RETURN_GENERATED_KEYS)) {
            stmt.setLong(1, alert.getTransactionId());
            stmt.setString(2, alert.getSeverity() != null ? alert.getSeverity().name() : AlertSeverity.MEDIUM.name());
            stmt.setString(3, alert.getAlertSummary());
            stmt.setString(4, alert.getAlertMessage());
            stmt.setBoolean(5, alert.isResolved());
            stmt.setString(6, alert.getResolvedBy());
            stmt.setTimestamp(7, alert.getResolvedAt() != null ? Timestamp.from(alert.getResolvedAt()) : null);
            stmt.setString(8, alert.getResolutionNotes());
            stmt.setTimestamp(9, alert.getCreatedAt() != null ? Timestamp.from(alert.getCreatedAt()) : new Timestamp(System.currentTimeMillis()));

            stmt.executeUpdate();
            try (ResultSet generatedKeys = stmt.getGeneratedKeys()) {
                if (generatedKeys.next()) {
                    Long generatedId = generatedKeys.getLong(1);
                    alert.setAlertId(generatedId);
                    return generatedId;
                }
            }
        }
        return null;
    }

    public boolean resolveAlert(Connection conn, Long alertId, String resolvedBy, Instant resolvedAt, String resolutionNotes) throws SQLException {
        try (PreparedStatement stmt = conn.prepareStatement(RESOLVE_SQL)) {
            stmt.setString(1, resolvedBy);
            stmt.setTimestamp(2, Timestamp.from(resolvedAt));
            stmt.setString(3, resolutionNotes);
            stmt.setLong(4, alertId);

            return stmt.executeUpdate() > 0;
        }
    }

    public static FraudAlert mapRow(ResultSet rs) throws SQLException {
        FraudAlert alert = new FraudAlert();
        alert.setAlertId(rs.getLong("alert_id"));
        alert.setTransactionId(rs.getLong("transaction_id"));
        alert.setSeverity(AlertSeverity.fromString(rs.getString("severity")));
        alert.setAlertSummary(rs.getString("alert_summary"));
        alert.setAlertMessage(rs.getString("alert_message"));
        alert.setResolved(rs.getBoolean("is_resolved"));
        alert.setResolvedBy(rs.getString("resolved_by"));

        Timestamp resolvedTs = rs.getTimestamp("resolved_at");
        if (resolvedTs != null) {
            alert.setResolvedAt(resolvedTs.toInstant());
        }
        alert.setResolutionNotes(rs.getString("resolution_notes"));
        
        long unresolvedTx = rs.getLong("unresolved_tx_id");
        if (!rs.wasNull()) {
            alert.setUnresolvedTxId(unresolvedTx);
        }

        Timestamp createdTs = rs.getTimestamp("created_at");
        if (createdTs != null) {
            alert.setCreatedAt(createdTs.toInstant());
        }
        return alert;
    }
}

