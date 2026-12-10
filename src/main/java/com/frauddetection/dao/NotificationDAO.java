package com.frauddetection.dao;

import com.frauddetection.config.DatabaseConfig;
import com.frauddetection.model.Notification;
import com.frauddetection.model.enums.NotificationType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Data Access Object for 'notifications' table.
 * Supports inbox retrieval, unread notifications filtering, and read status tracking.
 */
public class NotificationDAO {

    private static final Logger logger = LoggerFactory.getLogger(NotificationDAO.class);

    private static final String COLUMNS = 
            "notification_id, user_id, transaction_id, alert_id, notification_type, " +
            "title, message, is_read, created_at, read_at";

    private static final String SELECT_BY_ID = 
            "SELECT " + COLUMNS + " FROM notifications WHERE notification_id = ?";

    private static final String SELECT_BY_USER_ID = 
            "SELECT " + COLUMNS + " FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT ?";

    private static final String SELECT_UNREAD_BY_USER_ID = 
            "SELECT " + COLUMNS + " FROM notifications WHERE user_id = ? AND is_read = FALSE ORDER BY created_at DESC";

    private static final String INSERT_SQL = 
            "INSERT INTO notifications (user_id, transaction_id, alert_id, notification_type, " +
            "title, message, is_read, created_at, read_at) " +
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";

    private static final String MARK_AS_READ_SQL = 
            "UPDATE notifications SET is_read = TRUE, read_at = ? WHERE notification_id = ? AND is_read = FALSE";

    public Optional<Notification> findById(Long notificationId) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection();
             PreparedStatement stmt = conn.prepareStatement(SELECT_BY_ID)) {
            stmt.setLong(1, notificationId);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(mapRow(rs));
                }
            }
        }
        return Optional.empty();
    }

    public List<Notification> findByUserId(String userId, int limit) throws SQLException {
        List<Notification> list = new ArrayList<>();
        try (Connection conn = DatabaseConfig.getConnection();
             PreparedStatement stmt = conn.prepareStatement(SELECT_BY_USER_ID)) {
            stmt.setString(1, userId);
            stmt.setInt(2, limit > 0 ? limit : 50);
            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    list.add(mapRow(rs));
                }
            }
        }
        return list;
    }

    public List<Notification> findUnreadByUserId(String userId) throws SQLException {
        List<Notification> list = new ArrayList<>();
        try (Connection conn = DatabaseConfig.getConnection();
             PreparedStatement stmt = conn.prepareStatement(SELECT_UNREAD_BY_USER_ID)) {
            stmt.setString(1, userId);
            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    list.add(mapRow(rs));
                }
            }
        }
        return list;
    }

    public Long insert(Notification notification) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return insert(conn, notification);
        }
    }

    public Long insert(Connection conn, Notification notification) throws SQLException {
        try (PreparedStatement stmt = conn.prepareStatement(INSERT_SQL, Statement.RETURN_GENERATED_KEYS)) {
            stmt.setString(1, notification.getUserId());
            if (notification.getTransactionId() != null) {
                stmt.setLong(2, notification.getTransactionId());
            } else {
                stmt.setNull(2, Types.BIGINT);
            }
            if (notification.getAlertId() != null) {
                stmt.setLong(3, notification.getAlertId());
            } else {
                stmt.setNull(3, Types.BIGINT);
            }
            stmt.setString(4, notification.getNotificationType() != null ? notification.getNotificationType().name() : NotificationType.TRANSACTION_CONFIRMATION.name());
            stmt.setString(5, notification.getTitle());
            stmt.setString(6, notification.getMessage());
            stmt.setBoolean(7, notification.isRead());
            stmt.setTimestamp(8, notification.getCreatedAt() != null ? Timestamp.from(notification.getCreatedAt()) : new Timestamp(System.currentTimeMillis()));
            stmt.setTimestamp(9, notification.getReadAt() != null ? Timestamp.from(notification.getReadAt()) : null);

            stmt.executeUpdate();
            try (ResultSet generatedKeys = stmt.getGeneratedKeys()) {
                if (generatedKeys.next()) {
                    Long generatedId = generatedKeys.getLong(1);
                    notification.setNotificationId(generatedId);
                    return generatedId;
                }
            }
        }
        return null;
    }

    public boolean markAsRead(Long notificationId, Instant readAt) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return markAsRead(conn, notificationId, readAt);
        }
    }

    public boolean markAsRead(Connection conn, Long notificationId, Instant readAt) throws SQLException {
        try (PreparedStatement stmt = conn.prepareStatement(MARK_AS_READ_SQL)) {
            stmt.setTimestamp(1, Timestamp.from(readAt != null ? readAt : Instant.now()));
            stmt.setLong(2, notificationId);
            return stmt.executeUpdate() > 0;
        }
    }

    public static Notification mapRow(ResultSet rs) throws SQLException {
        Notification notification = new Notification();
        notification.setNotificationId(rs.getLong("notification_id"));
        notification.setUserId(rs.getString("user_id"));

        long txId = rs.getLong("transaction_id");
        if (!rs.wasNull()) {
            notification.setTransactionId(txId);
        }

        long alertId = rs.getLong("alert_id");
        if (!rs.wasNull()) {
            notification.setAlertId(alertId);
        }

        notification.setNotificationType(NotificationType.fromString(rs.getString("notification_type")));
        notification.setTitle(rs.getString("title"));
        notification.setMessage(rs.getString("message"));
        notification.setRead(rs.getBoolean("is_read"));

        Timestamp createdTs = rs.getTimestamp("created_at");
        if (createdTs != null) {
            notification.setCreatedAt(createdTs.toInstant());
        }

        Timestamp readTs = rs.getTimestamp("read_at");
        if (readTs != null) {
            notification.setReadAt(readTs.toInstant());
        }

        return notification;
    }
}

