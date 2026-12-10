package com.frauddetection.dao;

import com.frauddetection.config.DatabaseConfig;
import com.frauddetection.model.AiChatHistory;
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
 * Data Access Object for 'ai_chat_history' table.
 * Restricted to administrators for forensic investigation dialogues.
 */
public class AiChatHistoryDAO {

    private static final Logger logger = LoggerFactory.getLogger(AiChatHistoryDAO.class);

    private static final String COLUMNS = 
            "chat_id, admin_id, transaction_id, alert_id, prompt, response, created_at";

    private static final String SELECT_BY_ID = 
            "SELECT " + COLUMNS + " FROM ai_chat_history WHERE chat_id = ?";

    private static final String SELECT_BY_ADMIN_ID = 
            "SELECT " + COLUMNS + " FROM ai_chat_history WHERE admin_id = ? ORDER BY created_at DESC LIMIT ?";

    private static final String SELECT_BY_TX_ID = 
            "SELECT " + COLUMNS + " FROM ai_chat_history WHERE transaction_id = ? ORDER BY created_at DESC";

    private static final String SELECT_BY_TX_ID_ASC = 
            "SELECT " + COLUMNS + " FROM ai_chat_history WHERE transaction_id = ? ORDER BY created_at ASC";

    private static final String DELETE_BY_TX_ID = 
            "DELETE FROM ai_chat_history WHERE transaction_id = ?";

    private static final String INSERT_SQL = 
            "INSERT INTO ai_chat_history (admin_id, transaction_id, alert_id, prompt, response, created_at) " +
            "VALUES (?, ?, ?, ?, ?, ?)";

    public Optional<AiChatHistory> findById(Long chatId) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection();
             PreparedStatement stmt = conn.prepareStatement(SELECT_BY_ID)) {
            stmt.setLong(1, chatId);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(mapRow(rs));
                }
            }
        }
        return Optional.empty();
    }

    public List<AiChatHistory> findByAdminId(String adminId, int limit) throws SQLException {
        List<AiChatHistory> list = new ArrayList<>();
        try (Connection conn = DatabaseConfig.getConnection();
             PreparedStatement stmt = conn.prepareStatement(SELECT_BY_ADMIN_ID)) {
            stmt.setString(1, adminId);
            stmt.setInt(2, limit > 0 ? limit : 50);
            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    list.add(mapRow(rs));
                }
            }
        }
        return list;
    }

    public List<AiChatHistory> findByTransactionId(Long transactionId) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return findByTransactionId(conn, transactionId);
        }
    }

    public List<AiChatHistory> findByTransactionId(Connection conn, Long transactionId) throws SQLException {
        List<AiChatHistory> list = new ArrayList<>();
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

    public List<AiChatHistory> findByTransactionIdAsc(Long transactionId) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return findByTransactionIdAsc(conn, transactionId);
        }
    }

    public List<AiChatHistory> findByTransactionIdAsc(Connection conn, Long transactionId) throws SQLException {
        List<AiChatHistory> list = new ArrayList<>();
        try (PreparedStatement stmt = conn.prepareStatement(SELECT_BY_TX_ID_ASC)) {
            stmt.setLong(1, transactionId);
            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    list.add(mapRow(rs));
                }
            }
        }
        return list;
    }

    public boolean deleteByTransactionId(Long transactionId) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return deleteByTransactionId(conn, transactionId);
        }
    }

    public boolean deleteByTransactionId(Connection conn, Long transactionId) throws SQLException {
        try (PreparedStatement stmt = conn.prepareStatement(DELETE_BY_TX_ID)) {
            stmt.setLong(1, transactionId);
            return stmt.executeUpdate() >= 0;
        }
    }

    public Long insert(AiChatHistory chat) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return insert(conn, chat);
        }
    }

    public Long insert(Connection conn, AiChatHistory chat) throws SQLException {
        try (PreparedStatement stmt = conn.prepareStatement(INSERT_SQL, Statement.RETURN_GENERATED_KEYS)) {
            stmt.setString(1, chat.getAdminId());
            if (chat.getTransactionId() != null) {
                stmt.setLong(2, chat.getTransactionId());
            } else {
                stmt.setNull(2, Types.BIGINT);
            }
            if (chat.getAlertId() != null) {
                stmt.setLong(3, chat.getAlertId());
            } else {
                stmt.setNull(3, Types.BIGINT);
            }
            stmt.setString(4, chat.getPrompt());
            stmt.setString(5, chat.getResponse());
            stmt.setTimestamp(6, chat.getCreatedAt() != null ? Timestamp.from(chat.getCreatedAt()) : new Timestamp(System.currentTimeMillis()));

            stmt.executeUpdate();
            try (ResultSet generatedKeys = stmt.getGeneratedKeys()) {
                if (generatedKeys.next()) {
                    Long generatedId = generatedKeys.getLong(1);
                    chat.setChatId(generatedId);
                    return generatedId;
                }
            }
        }
        return null;
    }

    public static AiChatHistory mapRow(ResultSet rs) throws SQLException {
        AiChatHistory chat = new AiChatHistory();
        chat.setChatId(rs.getLong("chat_id"));
        chat.setAdminId(rs.getString("admin_id"));

        long txId = rs.getLong("transaction_id");
        if (!rs.wasNull()) {
            chat.setTransactionId(txId);
        }

        long alertId = rs.getLong("alert_id");
        if (!rs.wasNull()) {
            chat.setAlertId(alertId);
        }

        chat.setPrompt(rs.getString("prompt"));
        chat.setResponse(rs.getString("response"));

        Timestamp createdTs = rs.getTimestamp("created_at");
        if (createdTs != null) {
            chat.setCreatedAt(createdTs.toInstant());
        }

        return chat;
    }
}

