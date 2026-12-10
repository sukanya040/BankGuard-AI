package com.frauddetection.dao;

import com.frauddetection.config.DatabaseConfig;
import com.frauddetection.model.InvestigationNote;
import com.frauddetection.model.enums.ReviewDecision;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Data Access Object for 'investigation_notes' table.
 * Append-only immutable administrative audit trail.
 */
public class InvestigationNoteDAO {

    private static final Logger logger = LoggerFactory.getLogger(InvestigationNoteDAO.class);

    private static final String COLUMNS = 
            "note_id, transaction_id, alert_id, admin_id, decision, notes, " +
            "previous_risk_score, updated_risk_score, created_at";

    private static final String SELECT_BY_ID = 
            "SELECT " + COLUMNS + " FROM investigation_notes WHERE note_id = ?";

    private static final String SELECT_BY_TX_ID = 
            "SELECT " + COLUMNS + " FROM investigation_notes WHERE transaction_id = ? ORDER BY created_at ASC";

    private static final String SELECT_LATEST_BY_TX_ID = 
            "SELECT " + COLUMNS + " FROM investigation_notes WHERE transaction_id = ? ORDER BY created_at DESC LIMIT 1";

    private static final String INSERT_SQL = 
            "INSERT INTO investigation_notes (transaction_id, alert_id, admin_id, decision, notes, " +
            "previous_risk_score, updated_risk_score, created_at) " +
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)";

    public Optional<InvestigationNote> findById(Long noteId) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection();
             PreparedStatement stmt = conn.prepareStatement(SELECT_BY_ID)) {
            stmt.setLong(1, noteId);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(mapRow(rs));
                }
            }
        }
        return Optional.empty();
    }

    public List<InvestigationNote> findByTransactionId(Long transactionId) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return findByTransactionId(conn, transactionId);
        }
    }

    public List<InvestigationNote> findByTransactionId(Connection conn, Long transactionId) throws SQLException {
        List<InvestigationNote> list = new ArrayList<>();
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

    public Optional<InvestigationNote> findLatestByTransactionId(Long transactionId) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection();
             PreparedStatement stmt = conn.prepareStatement(SELECT_LATEST_BY_TX_ID)) {
            stmt.setLong(1, transactionId);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(mapRow(rs));
                }
            }
        }
        return Optional.empty();
    }

    public Long insert(InvestigationNote note) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return insert(conn, note);
        }
    }

    public Long insert(Connection conn, InvestigationNote note) throws SQLException {
        try (PreparedStatement stmt = conn.prepareStatement(INSERT_SQL, Statement.RETURN_GENERATED_KEYS)) {
            stmt.setLong(1, note.getTransactionId());
            if (note.getAlertId() != null) {
                stmt.setLong(2, note.getAlertId());
            } else {
                stmt.setNull(2, Types.BIGINT);
            }
            stmt.setString(3, note.getAdminId());
            stmt.setString(4, note.getDecision() != null ? note.getDecision().name() : ReviewDecision.UNDER_INVESTIGATION.name());
            stmt.setString(5, note.getNotes());
            stmt.setInt(6, note.getPreviousRiskScore());
            stmt.setInt(7, note.getUpdatedRiskScore());
            stmt.setTimestamp(8, note.getCreatedAt() != null ? Timestamp.from(note.getCreatedAt()) : new Timestamp(System.currentTimeMillis()));

            stmt.executeUpdate();
            try (ResultSet generatedKeys = stmt.getGeneratedKeys()) {
                if (generatedKeys.next()) {
                    Long generatedId = generatedKeys.getLong(1);
                    note.setNoteId(generatedId);
                    return generatedId;
                }
            }
        }
        return null;
    }

    public static InvestigationNote mapRow(ResultSet rs) throws SQLException {
        InvestigationNote note = new InvestigationNote();
        note.setNoteId(rs.getLong("note_id"));
        note.setTransactionId(rs.getLong("transaction_id"));

        long alertId = rs.getLong("alert_id");
        if (!rs.wasNull()) {
            note.setAlertId(alertId);
        }

        note.setAdminId(rs.getString("admin_id"));
        note.setDecision(ReviewDecision.fromString(rs.getString("decision")));
        note.setNotes(rs.getString("notes"));
        note.setPreviousRiskScore(rs.getInt("previous_risk_score"));
        note.setUpdatedRiskScore(rs.getInt("updated_risk_score"));

        Timestamp createdTs = rs.getTimestamp("created_at");
        if (createdTs != null) {
            note.setCreatedAt(createdTs.toInstant());
        }

        return note;
    }
}

