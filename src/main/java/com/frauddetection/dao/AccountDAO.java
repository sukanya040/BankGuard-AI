package com.frauddetection.dao;

import com.frauddetection.config.DatabaseConfig;
import com.frauddetection.model.Account;
import com.frauddetection.model.enums.AccountStatus;
import com.frauddetection.model.enums.RiskLevel;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.math.BigDecimal;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.util.Optional;

/**
 * Data Access Object for 'accounts' table.
 * Supports account creation, retrieval, balance updates, and risk reassessment.
 */
public class AccountDAO {

    private static final Logger logger = LoggerFactory.getLogger(AccountDAO.class);

    private static final String COLUMNS = 
            "account_id, user_id, account_number, balance, currency, account_risk_score, account_risk_level, status, created_at, updated_at";

    private static final String SELECT_BY_ID = 
            "SELECT " + COLUMNS + " FROM accounts WHERE account_id = ?";

    private static final String SELECT_BY_USER_ID = 
            "SELECT " + COLUMNS + " FROM accounts WHERE user_id = ?";

    private static final String SELECT_BY_ACCOUNT_NUMBER = 
            "SELECT " + COLUMNS + " FROM accounts WHERE account_number = ?";

    private static final String INSERT_SQL = 
            "INSERT INTO accounts (user_id, account_number, balance, currency, account_risk_score, account_risk_level, status, created_at, updated_at) " +
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";

    private static final String UPDATE_BALANCE_SQL = 
            "UPDATE accounts SET balance = ?, updated_at = ? WHERE account_id = ?";

    private static final String UPDATE_RISK_SQL = 
            "UPDATE accounts SET account_risk_score = ?, account_risk_level = ?, updated_at = ? WHERE account_id = ?";

    private static final String ASSIGN_ACCOUNT_SQL = 
            "UPDATE accounts SET user_id = ?, updated_at = ? WHERE account_number = ? AND user_id IS NULL";

    public Optional<Account> findById(Long accountId) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return findById(conn, accountId, false);
        }
    }

    public Optional<Account> findById(Connection conn, Long accountId, boolean forUpdate) throws SQLException {
        String sql = forUpdate ? (SELECT_BY_ID + " FOR UPDATE") : SELECT_BY_ID;
        try (PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setLong(1, accountId);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(mapRow(rs));
                }
            }
        }
        return Optional.empty();
    }

    public Optional<Account> findByUserId(String userId) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return findByUserId(conn, userId, false);
        }
    }

    public Optional<Account> findByUserId(Connection conn, String userId, boolean forUpdate) throws SQLException {
        String sql = forUpdate ? (SELECT_BY_USER_ID + " FOR UPDATE") : SELECT_BY_USER_ID;
        try (PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setString(1, userId);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(mapRow(rs));
                }
            }
        }
        return Optional.empty();
    }

    public Optional<Account> findByAccountNumber(String accountNumber) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return findByAccountNumber(conn, accountNumber, false);
        }
    }

    public Optional<Account> findByAccountNumber(Connection conn, String accountNumber, boolean forUpdate) throws SQLException {
        String sql = forUpdate ? (SELECT_BY_ACCOUNT_NUMBER + " FOR UPDATE") : SELECT_BY_ACCOUNT_NUMBER;
        try (PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setString(1, accountNumber);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(mapRow(rs));
                }
            }
        }
        return Optional.empty();
    }

    public int countTotal() throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection();
             PreparedStatement stmt = conn.prepareStatement("SELECT COUNT(*) FROM accounts");
             ResultSet rs = stmt.executeQuery()) {
            if (rs.next()) {
                return rs.getInt(1);
            }
        }
        return 0;
    }

    public Long insert(Account account) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return insert(conn, account);
        }
    }

    public Long insert(Connection conn, Account account) throws SQLException {
        try (PreparedStatement stmt = conn.prepareStatement(INSERT_SQL, Statement.RETURN_GENERATED_KEYS)) {
            if (account.getUserId() != null) {
                stmt.setString(1, account.getUserId());
            } else {
                stmt.setNull(1, java.sql.Types.CHAR);
            }
            stmt.setString(2, account.getAccountNumber());
            stmt.setBigDecimal(3, account.getBalance() != null ? account.getBalance() : Account.DEFAULT_INITIAL_BALANCE);
            stmt.setString(4, account.getCurrency() != null ? account.getCurrency() : Account.DEFAULT_CURRENCY);
            stmt.setInt(5, account.getAccountRiskScore());
            stmt.setString(6, account.getAccountRiskLevel() != null ? account.getAccountRiskLevel().name() : RiskLevel.LOW.name());
            stmt.setString(7, account.getStatus() != null ? account.getStatus().name() : AccountStatus.ACTIVE.name());
            stmt.setTimestamp(8, account.getCreatedAt() != null ? Timestamp.from(account.getCreatedAt()) : new Timestamp(System.currentTimeMillis()));
            stmt.setTimestamp(9, account.getUpdatedAt() != null ? Timestamp.from(account.getUpdatedAt()) : new Timestamp(System.currentTimeMillis()));

            stmt.executeUpdate();
            try (ResultSet generatedKeys = stmt.getGeneratedKeys()) {
                if (generatedKeys.next()) {
                    Long generatedId = generatedKeys.getLong(1);
                    account.setAccountId(generatedId);
                    return generatedId;
                }
            }
        }
        return null;
    }

    /**
     * Atomically assigns an unassigned bank account to a customer profile.
     * Enforces condition 'user_id IS NULL' to prevent race conditions.
     *
     * @param conn active transaction connection
     * @param accountNumber target bank account number
     * @param userId newly registered customer ID
     * @return true if assignment succeeded; false if account does not exist or was already assigned
     * @throws SQLException on database execution error
     */
    public boolean assignToUser(Connection conn, String accountNumber, String userId) throws SQLException {
        try (PreparedStatement stmt = conn.prepareStatement(ASSIGN_ACCOUNT_SQL)) {
            stmt.setString(1, userId);
            stmt.setTimestamp(2, new Timestamp(System.currentTimeMillis()));
            stmt.setString(3, accountNumber);
            return stmt.executeUpdate() > 0;
        }
    }

    public boolean assignToUser(String accountNumber, String userId) throws SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return assignToUser(conn, accountNumber, userId);
        }
    }

    public boolean updateBalance(Connection conn, Long accountId, BigDecimal newBalance) throws SQLException {
        try (PreparedStatement stmt = conn.prepareStatement(UPDATE_BALANCE_SQL)) {
            stmt.setBigDecimal(1, newBalance);
            stmt.setTimestamp(2, new Timestamp(System.currentTimeMillis()));
            stmt.setLong(3, accountId);
            return stmt.executeUpdate() > 0;
        }
    }

    public boolean updateRisk(Connection conn, Long accountId, int riskScore, RiskLevel riskLevel) throws SQLException {
        try (PreparedStatement stmt = conn.prepareStatement(UPDATE_RISK_SQL)) {
            stmt.setInt(1, riskScore);
            stmt.setString(2, riskLevel.name());
            stmt.setTimestamp(3, new Timestamp(System.currentTimeMillis()));
            stmt.setLong(4, accountId);
            return stmt.executeUpdate() > 0;
        }
    }

    public static Account mapRow(ResultSet rs) throws SQLException {
        Account account = new Account();
        account.setAccountId(rs.getLong("account_id"));
        account.setUserId(rs.getString("user_id"));
        account.setAccountNumber(rs.getString("account_number"));
        account.setBalance(rs.getBigDecimal("balance"));
        account.setCurrency(rs.getString("currency"));
        account.setAccountRiskScore(rs.getInt("account_risk_score"));
        account.setAccountRiskLevel(RiskLevel.fromString(rs.getString("account_risk_level")));
        account.setStatus(AccountStatus.fromString(rs.getString("status")));

        Timestamp createdTs = rs.getTimestamp("created_at");
        if (createdTs != null) {
            account.setCreatedAt(createdTs.toInstant());
        }
        Timestamp updatedTs = rs.getTimestamp("updated_at");
        if (updatedTs != null) {
            account.setUpdatedAt(updatedTs.toInstant());
        }
        return account;
    }
}

