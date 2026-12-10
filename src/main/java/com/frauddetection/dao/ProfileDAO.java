package com.frauddetection.dao;

import com.frauddetection.config.DatabaseConfig;
import com.frauddetection.model.Profile;
import com.frauddetection.model.enums.ProfileStatus;
import com.frauddetection.model.enums.UserRole;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Data Access Object for 'profiles' table.
 * Uses explicit column queries and respects column-level privileges.
 */
public class ProfileDAO {

    private static final Logger logger = LoggerFactory.getLogger(ProfileDAO.class);

    private static final String COLUMNS = "id, email, password_hash, full_name, role, status, created_at, updated_at";

    private static final String SELECT_BY_ID = 
            "SELECT " + COLUMNS + " FROM profiles WHERE id = ?";

    private static final String SELECT_BY_EMAIL = 
            "SELECT " + COLUMNS + " FROM profiles WHERE email = ?";

    private static final String SELECT_BY_ROLE = 
            "SELECT " + COLUMNS + " FROM profiles WHERE role = ? AND status = 'ACTIVE'";

    // Standard application insert: intentionally omits 'role' column to respect MySQL
    // column-level grants for fraud_app_user and enforce DEFAULT 'USER' at the schema layer.
    private static final String INSERT_SQL = 
            "INSERT INTO profiles (id, email, password_hash, full_name, status, created_at, updated_at) " +
            "VALUES (?, ?, ?, ?, ?, ?, ?)";

    // Administrative / DBA insert: explicitly includes 'role'.
    // Requires a database connection with INSERT privilege on the 'role' column.
    private static final String INSERT_WITH_ROLE_SQL = 
            "INSERT INTO profiles (id, email, password_hash, full_name, role, status, created_at, updated_at) " +
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)";

    private static final String UPDATE_SQL = 
            "UPDATE profiles SET full_name = ?, status = ?, updated_at = ? WHERE id = ?";

    public static String getInsertSql() {
        return INSERT_SQL;
    }

    public static String getInsertWithRoleSql() {
        return INSERT_WITH_ROLE_SQL;
    }

    public static String getUpdateSql() {
        return UPDATE_SQL;
    }

    public Optional<Profile> findById(String id) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection();
             PreparedStatement stmt = conn.prepareStatement(SELECT_BY_ID)) {
            stmt.setString(1, id);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(mapRow(rs));
                }
            }
        }
        return Optional.empty();
    }

    public Optional<Profile> findByEmail(String email) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection();
             PreparedStatement stmt = conn.prepareStatement(SELECT_BY_EMAIL)) {
            stmt.setString(1, email);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(mapRow(rs));
                }
            }
        }
        return Optional.empty();
    }

    public List<Profile> findByRole(UserRole role) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return findByRole(conn, role);
        }
    }

    public List<Profile> findByRole(Connection conn, UserRole role) throws SQLException {
        List<Profile> list = new ArrayList<>();
        try (PreparedStatement stmt = conn.prepareStatement(SELECT_BY_ROLE)) {
            stmt.setString(1, role != null ? role.name() : UserRole.USER.name());
            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    list.add(mapRow(rs));
                }
            }
        }
        return list;
    }

    public void insert(Profile profile) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            insert(conn, profile);
        }
    }

    /**
     * Standard registration insertion: binds 7 parameters (omits 'role').
     * The database automatically supplies DEFAULT 'USER'.
     */
    public void insert(Connection conn, Profile profile) throws SQLException {
        try (PreparedStatement stmt = conn.prepareStatement(INSERT_SQL)) {
            stmt.setString(1, profile.getId());
            stmt.setString(2, profile.getEmail());
            stmt.setString(3, profile.getPasswordHash());
            stmt.setString(4, profile.getFullName());
            stmt.setString(5, profile.getStatus() != null ? profile.getStatus().name() : ProfileStatus.ACTIVE.name());
            stmt.setTimestamp(6, profile.getCreatedAt() != null ? Timestamp.from(profile.getCreatedAt()) : new Timestamp(System.currentTimeMillis()));
            stmt.setTimestamp(7, profile.getUpdatedAt() != null ? Timestamp.from(profile.getUpdatedAt()) : new Timestamp(System.currentTimeMillis()));

            stmt.executeUpdate();
            if (profile.getRole() == null) {
                profile.setRole(UserRole.USER);
            }
            logger.debug("Inserted profile with ID: {} (assigned default USER role)", profile.getId());
        }
    }

    /**
     * Administrative insertion: binds 8 parameters including explicit 'role'.
     * Intended for DBA or privileged connections that possess INSERT privilege on 'role'.
     */
    public void insertWithRole(Profile profile) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            insertWithRole(conn, profile);
        }
    }

    /**
     * Administrative insertion: binds 8 parameters including explicit 'role'.
     */
    public void insertWithRole(Connection conn, Profile profile) throws SQLException {
        try (PreparedStatement stmt = conn.prepareStatement(INSERT_WITH_ROLE_SQL)) {
            stmt.setString(1, profile.getId());
            stmt.setString(2, profile.getEmail());
            stmt.setString(3, profile.getPasswordHash());
            stmt.setString(4, profile.getFullName());
            stmt.setString(5, profile.getRole() != null ? profile.getRole().name() : UserRole.USER.name());
            stmt.setString(6, profile.getStatus() != null ? profile.getStatus().name() : ProfileStatus.ACTIVE.name());
            stmt.setTimestamp(7, profile.getCreatedAt() != null ? Timestamp.from(profile.getCreatedAt()) : new Timestamp(System.currentTimeMillis()));
            stmt.setTimestamp(8, profile.getUpdatedAt() != null ? Timestamp.from(profile.getUpdatedAt()) : new Timestamp(System.currentTimeMillis()));

            stmt.executeUpdate();
            logger.debug("Inserted profile with ID: {} and explicit role: {}", profile.getId(), profile.getRole());
        }
    }

    public boolean update(Profile profile) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return update(conn, profile);
        }
    }

    public boolean update(Connection conn, Profile profile) throws SQLException {
        try (PreparedStatement stmt = conn.prepareStatement(UPDATE_SQL)) {
            stmt.setString(1, profile.getFullName());
            stmt.setString(2, profile.getStatus() != null ? profile.getStatus().name() : ProfileStatus.ACTIVE.name());
            stmt.setTimestamp(3, new Timestamp(System.currentTimeMillis()));
            stmt.setString(4, profile.getId());

            return stmt.executeUpdate() > 0;
        }
    }

    public static Profile mapRow(ResultSet rs) throws SQLException {
        Profile profile = new Profile();
        profile.setId(rs.getString("id"));
        profile.setEmail(rs.getString("email"));
        profile.setPasswordHash(rs.getString("password_hash"));
        profile.setFullName(rs.getString("full_name"));
        profile.setRole(UserRole.fromString(rs.getString("role")));
        profile.setStatus(ProfileStatus.fromString(rs.getString("status")));

        Timestamp createdTs = rs.getTimestamp("created_at");
        if (createdTs != null) {
            profile.setCreatedAt(createdTs.toInstant());
        }
        Timestamp updatedTs = rs.getTimestamp("updated_at");
        if (updatedTs != null) {
            profile.setUpdatedAt(updatedTs.toInstant());
        }
        return profile;
    }
}

