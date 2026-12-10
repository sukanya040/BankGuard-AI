-- ============================================================================
-- AI-Powered Transaction Fraud Detection and Intelligent Investigation System
-- Database Schema: transaction_fraud_db
-- Target Platform: MySQL 8.0.16+ (InnoDB Engine)
-- Character Set: utf8mb4, Collation: utf8mb4_unicode_ci
-- ============================================================================

-- Create database catalog if not already present
CREATE DATABASE IF NOT EXISTS transaction_fraud_db
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE transaction_fraud_db;

-- ############################################################################
-- TABLE 1: profiles
-- User identity, role-based authorization, and profile status.
-- Notes:
--   - Role is restricted to 'USER' or 'ADMIN' (default 'USER').
--   - Application database user (fraud_app_user) has column-level grants
--     omitting 'role' on INSERT/UPDATE, preventing self-elevation to ADMIN.
--   - ADMIN provisioning is performed exclusively via trusted DBA connection.
-- ############################################################################
CREATE TABLE profiles (
    id CHAR(36) PRIMARY KEY,
    email VARCHAR(255) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    full_name VARCHAR(100) NOT NULL,
    role ENUM('USER', 'ADMIN') NOT NULL DEFAULT 'USER',
    status ENUM('ACTIVE', 'SUSPENDED') NOT NULL DEFAULT 'ACTIVE',
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    CONSTRAINT uq_profiles_email UNIQUE (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ############################################################################
-- TABLE 2: accounts
-- Simulated customer bank accounts in Indian Rupees (INR / ₹).
-- Notes:
--   - At most one account per user when assigned (enforced by uq_accounts_user_id).
--   - user_id is NULL for available/unassigned accounts awaiting customer registration.
--   - Standard simulated initial balance: ₹50,000.00.
--   - account_risk_score and account_risk_level are aligned via CHECK constraint:
--       LOW: 0 to 29 | MEDIUM: 30 to 59 | HIGH: 60 to 100
-- ############################################################################
CREATE TABLE accounts (
    account_id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id CHAR(36) NULL,
    account_number VARCHAR(34) NOT NULL,
    balance DECIMAL(15, 2) NOT NULL DEFAULT 50000.00,
    currency CHAR(3) NOT NULL DEFAULT 'INR',
    account_risk_score INT NOT NULL DEFAULT 0,
    account_risk_level ENUM('LOW', 'MEDIUM', 'HIGH') NOT NULL DEFAULT 'LOW',
    status ENUM('ACTIVE', 'SUSPENDED') NOT NULL DEFAULT 'ACTIVE',
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    CONSTRAINT fk_accounts_user FOREIGN KEY (user_id) 
        REFERENCES profiles(id) ON DELETE RESTRICT,
    CONSTRAINT uq_accounts_user_id UNIQUE (user_id),
    CONSTRAINT uq_accounts_account_number UNIQUE (account_number),
    CONSTRAINT chk_accounts_balance CHECK (balance >= 0.00),
    CONSTRAINT chk_accounts_currency CHECK (currency = 'INR'),
    CONSTRAINT chk_accounts_risk_consistency CHECK (
        (account_risk_score BETWEEN 0 AND 29 AND account_risk_level = 'LOW')
        OR (account_risk_score BETWEEN 30 AND 59 AND account_risk_level = 'MEDIUM')
        OR (account_risk_score BETWEEN 60 AND 100 AND account_risk_level = 'HIGH')
    )
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ############################################################################
-- TABLE 3: transactions
-- Financial transfer ledger recording both immutable initial risk scores
-- and mutable administrative review states.
-- Notes:
--   - Prohibits self-transfers (sender_account_id <> recipient_account_id).
--   - Enforces transaction_type = 'SIMULATED_TRANSFER' and currency = 'INR'.
--   - Initial risk assessment is permanent and guarded by trigger.
--   - Review metadata consistency enforced:
--       review_status = 'PENDING' <=> reviewed_by IS NULL AND reviewed_at IS NULL
--       review_status IN ('UNDER_INVESTIGATION', 'CONFIRMED_GENUINE', 'CONFIRMED_FRAUD', 'ESCALATED')
--         <=> reviewed_by IS NOT NULL AND reviewed_at IS NOT NULL
-- ############################################################################
CREATE TABLE transactions (
    transaction_id BIGINT AUTO_INCREMENT PRIMARY KEY,
    sender_account_id BIGINT NOT NULL,
    recipient_account_id BIGINT NOT NULL,
    amount DECIMAL(15, 2) NOT NULL,
    currency CHAR(3) NOT NULL DEFAULT 'INR',
    transaction_type VARCHAR(30) NOT NULL DEFAULT 'SIMULATED_TRANSFER',
    channel ENUM('ONLINE_BANKING', 'MOBILE_APP', 'ATM', 'POS') NOT NULL DEFAULT 'ONLINE_BANKING',
    initial_risk_score INT NOT NULL,
    current_risk_score INT NOT NULL,
    initial_risk_level ENUM('LOW', 'MEDIUM', 'HIGH') NOT NULL,
    current_risk_level ENUM('LOW', 'MEDIUM', 'HIGH') NOT NULL,
    flagged_rules JSON NULL,
    review_status ENUM('PENDING', 'UNDER_INVESTIGATION', 'CONFIRMED_GENUINE', 'CONFIRMED_FRAUD', 'ESCALATED') NOT NULL DEFAULT 'PENDING',
    reviewed_by CHAR(36) NULL,
    reviewed_at DATETIME(6) NULL,
    transaction_timestamp DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    CONSTRAINT fk_tx_sender FOREIGN KEY (sender_account_id) 
        REFERENCES accounts(account_id) ON DELETE RESTRICT,
    CONSTRAINT fk_tx_recipient FOREIGN KEY (recipient_account_id) 
        REFERENCES accounts(account_id) ON DELETE RESTRICT,
    CONSTRAINT fk_tx_reviewer FOREIGN KEY (reviewed_by) 
        REFERENCES profiles(id) ON DELETE RESTRICT,
    CONSTRAINT chk_tx_distinct_accounts CHECK (sender_account_id <> recipient_account_id),
    CONSTRAINT chk_tx_amount CHECK (amount > 0.00),
    CONSTRAINT chk_tx_type CHECK (transaction_type = 'SIMULATED_TRANSFER'),
    CONSTRAINT chk_tx_currency CHECK (currency = 'INR'),
    CONSTRAINT chk_tx_initial_risk_consistency CHECK (
        (initial_risk_score BETWEEN 0 AND 29 AND initial_risk_level = 'LOW')
        OR (initial_risk_score BETWEEN 30 AND 59 AND initial_risk_level = 'MEDIUM')
        OR (initial_risk_score BETWEEN 60 AND 100 AND initial_risk_level = 'HIGH')
    ),
    CONSTRAINT chk_tx_current_risk_consistency CHECK (
        (current_risk_score BETWEEN 0 AND 29 AND current_risk_level = 'LOW')
        OR (current_risk_score BETWEEN 30 AND 59 AND current_risk_level = 'MEDIUM')
        OR (current_risk_score BETWEEN 60 AND 100 AND current_risk_level = 'HIGH')
    ),
    CONSTRAINT chk_tx_review_metadata CHECK (
        (review_status = 'PENDING' AND reviewed_by IS NULL AND reviewed_at IS NULL)
        OR
        (review_status IN ('UNDER_INVESTIGATION', 'CONFIRMED_GENUINE', 'CONFIRMED_FRAUD', 'ESCALATED') 
         AND reviewed_by IS NOT NULL AND reviewed_at IS NOT NULL)
    )
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ############################################################################
-- TABLE 4: fraud_alerts
-- Elevated risk alerts generated for transactions with risk score >= 30.
-- Notes:
--   - Virtual generated column unresolved_tx_id paired with unique index
--     guarantees at most one active (unresolved) alert per transaction.
--   - chk_alert_resolution_consistency enforces complete resolution audit data
--     when is_resolved = TRUE, and strict nullity when is_resolved = FALSE.
-- ############################################################################
CREATE TABLE fraud_alerts (
    alert_id BIGINT AUTO_INCREMENT PRIMARY KEY,
    transaction_id BIGINT NOT NULL,
    severity ENUM('MEDIUM', 'HIGH') NOT NULL,
    alert_summary VARCHAR(255) NOT NULL,
    alert_message TEXT NOT NULL,
    is_resolved BOOLEAN NOT NULL DEFAULT FALSE,
    resolved_by CHAR(36) NULL,
    resolved_at DATETIME(6) NULL,
    resolution_notes TEXT NULL,
    unresolved_tx_id BIGINT GENERATED ALWAYS AS (
        CASE WHEN is_resolved = FALSE THEN transaction_id ELSE NULL END
    ) VIRTUAL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    CONSTRAINT fk_alerts_transaction FOREIGN KEY (transaction_id) 
        REFERENCES transactions(transaction_id) ON DELETE RESTRICT,
    CONSTRAINT fk_alerts_resolver FOREIGN KEY (resolved_by) 
        REFERENCES profiles(id) ON DELETE RESTRICT,
    CONSTRAINT uq_active_alert_per_transaction UNIQUE (unresolved_tx_id),
    CONSTRAINT chk_alert_resolution_consistency CHECK (
        (is_resolved = FALSE AND resolved_by IS NULL AND resolved_at IS NULL AND resolution_notes IS NULL)
        OR
        (is_resolved = TRUE AND resolved_by IS NOT NULL AND resolved_at IS NOT NULL AND resolution_notes IS NOT NULL)
    )
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ############################################################################
-- TABLE 5: notifications
-- In-app customer and administrative notifications.
-- Notes:
--   - Links optionally to transaction_id and alert_id.
--   - chk_notification_read_consistency guarantees read_at is populated
--     if and only if is_read = TRUE.
-- ############################################################################
CREATE TABLE notifications (
    notification_id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id CHAR(36) NOT NULL,
    transaction_id BIGINT NULL,
    alert_id BIGINT NULL,
    notification_type ENUM('TRANSACTION_CONFIRMATION', 'FRAUD_ALERT', 'ACCOUNT_NOTICE') NOT NULL DEFAULT 'TRANSACTION_CONFIRMATION',
    title VARCHAR(150) NOT NULL,
    message TEXT NOT NULL,
    is_read BOOLEAN NOT NULL DEFAULT FALSE,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    read_at DATETIME(6) NULL,
    CONSTRAINT fk_notifications_user FOREIGN KEY (user_id) 
        REFERENCES profiles(id) ON DELETE RESTRICT,
    CONSTRAINT fk_notifications_transaction FOREIGN KEY (transaction_id) 
        REFERENCES transactions(transaction_id) ON DELETE RESTRICT,
    CONSTRAINT fk_notifications_alert FOREIGN KEY (alert_id) 
        REFERENCES fraud_alerts(alert_id) ON DELETE RESTRICT,
    CONSTRAINT chk_notification_read_consistency CHECK (
        (is_read = FALSE AND read_at IS NULL)
        OR
        (is_read = TRUE AND read_at IS NOT NULL)
    )
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ############################################################################
-- TABLE 6: ai_chat_history
-- Forensic investigation dialogues between administrator and AI advisory engine.
-- Notes:
--   - Admin queries can link optionally to specific transactions and alerts.
--   - Append-only dialogue recording for investigation transparency.
-- ############################################################################
CREATE TABLE ai_chat_history (
    chat_id BIGINT AUTO_INCREMENT PRIMARY KEY,
    admin_id CHAR(36) NOT NULL,
    transaction_id BIGINT NULL,
    alert_id BIGINT NULL,
    prompt TEXT NOT NULL,
    response TEXT NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    CONSTRAINT fk_chat_admin FOREIGN KEY (admin_id) 
        REFERENCES profiles(id) ON DELETE RESTRICT,
    CONSTRAINT fk_chat_transaction FOREIGN KEY (transaction_id) 
        REFERENCES transactions(transaction_id) ON DELETE RESTRICT,
    CONSTRAINT fk_chat_alert FOREIGN KEY (alert_id) 
        REFERENCES fraud_alerts(alert_id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ############################################################################
-- TABLE 7: investigation_notes
-- Append-only immutable administrative audit trail (1:N per transaction).
-- Notes:
--   - Captures progressive review actions:
--       'UNDER_INVESTIGATION', 'CONFIRMED_GENUINE', 'CONFIRMED_FRAUD', 'ESCALATED'
--   - Engine triggers prohibit UPDATE and DELETE.
--   - The latest note's decision matches transactions.review_status.
-- ############################################################################
CREATE TABLE investigation_notes (
    note_id BIGINT AUTO_INCREMENT PRIMARY KEY,
    transaction_id BIGINT NOT NULL,
    alert_id BIGINT NULL,
    admin_id CHAR(36) NOT NULL,
    decision ENUM('UNDER_INVESTIGATION', 'CONFIRMED_GENUINE', 'CONFIRMED_FRAUD', 'ESCALATED') NOT NULL,
    notes TEXT NOT NULL,
    previous_risk_score INT NOT NULL,
    updated_risk_score INT NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    CONSTRAINT fk_inv_notes_transaction FOREIGN KEY (transaction_id) 
        REFERENCES transactions(transaction_id) ON DELETE RESTRICT,
    CONSTRAINT fk_inv_notes_alert FOREIGN KEY (alert_id) 
        REFERENCES fraud_alerts(alert_id) ON DELETE RESTRICT,
    CONSTRAINT fk_inv_notes_admin FOREIGN KEY (admin_id) 
        REFERENCES profiles(id) ON DELETE RESTRICT,
    CONSTRAINT chk_notes_prev_score CHECK (previous_risk_score BETWEEN 0 AND 100),
    CONSTRAINT chk_notes_upd_score CHECK (updated_risk_score BETWEEN 0 AND 100)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ############################################################################
-- PERFORMANCE INDEXES (NON-DUPLICATIVE)
-- Primary keys and UNIQUE constraints generate internal indexes in MySQL.
-- Below are all secondary performance and foreign key indexes.
-- ############################################################################

-- transactions: lookup by sender/recipient account and review status
CREATE INDEX idx_tx_sender_ts ON transactions(sender_account_id, transaction_timestamp DESC);
CREATE INDEX idx_tx_recipient_ts ON transactions(recipient_account_id, transaction_timestamp DESC);
CREATE INDEX idx_tx_review_status ON transactions(review_status);

-- fraud_alerts: lookup by transaction_id and unresolved queue filtering
CREATE INDEX idx_alerts_transaction_id ON fraud_alerts(transaction_id);
CREATE INDEX idx_alerts_unresolved_severity ON fraud_alerts(is_resolved, severity);

-- notifications: customer inbox unread filtering and references
CREATE INDEX idx_notifications_user_unread ON notifications(user_id, is_read, created_at DESC);
CREATE INDEX idx_notifications_transaction_id ON notifications(transaction_id);
CREATE INDEX idx_notifications_alert_id ON notifications(alert_id);

-- ai_chat_history: admin history ordering and transaction reference
CREATE INDEX idx_chat_admin_created ON ai_chat_history(admin_id, created_at DESC);
CREATE INDEX idx_chat_transaction_id ON ai_chat_history(transaction_id);
CREATE INDEX idx_chat_alert_id ON ai_chat_history(alert_id);

-- investigation_notes: forensic history lookups
CREATE INDEX idx_notes_transaction_id ON investigation_notes(transaction_id);
CREATE INDEX idx_notes_alert_id ON investigation_notes(alert_id);
CREATE INDEX idx_notes_admin_id ON investigation_notes(admin_id);

-- ############################################################################
-- DATABASE ENGINE TRIGGERS
-- ############################################################################
USE transaction_fraud_db;

DROP TRIGGER IF EXISTS trg_prevent_investigation_notes_update;
DROP TRIGGER IF EXISTS trg_prevent_investigation_notes_delete;
DROP TRIGGER IF EXISTS trg_prevent_initial_risk_update;

DELIMITER $$

-- Trigger 1: Enforce immutability of investigation notes on UPDATE
CREATE TRIGGER trg_prevent_investigation_notes_update
BEFORE UPDATE ON investigation_notes
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000'
    SET MESSAGE_TEXT = 'Investigation notes are immutable and cannot be updated.';
END$$

-- Trigger 2: Enforce immutability of investigation notes on DELETE
CREATE TRIGGER trg_prevent_investigation_notes_delete
BEFORE DELETE ON investigation_notes
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000'
    SET MESSAGE_TEXT = 'Investigation notes are immutable and cannot be deleted.';
END$$

-- Trigger 3: Enforce immutability of initial transaction risk score and level
CREATE TRIGGER trg_prevent_initial_risk_update
BEFORE UPDATE ON transactions
FOR EACH ROW
BEGIN
    IF (NEW.initial_risk_score <> OLD.initial_risk_score OR NEW.initial_risk_level <> OLD.initial_risk_level) THEN
        SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'Initial transaction risk score and level are immutable.';
    END IF;
END$$

DELIMITER ;

-- ############################################################################
-- APPLICATION DATABASE USER PRIVILEGES (REFERENCE / DBA SETUP)
-- Note: Run these statements as DBA/root to provision the application user.
-- Replace <APP_DB_PASSWORD_PLACEHOLDER> with a strong password.
-- ############################################################################
/*
CREATE USER IF NOT EXISTS 'fraud_app_user'@'localhost' 
    IDENTIFIED BY '<APP_DB_PASSWORD_PLACEHOLDER>';

-- PROFILES: Column-Level Privilege Grants
GRANT SELECT ON transaction_fraud_db.profiles TO 'fraud_app_user'@'localhost';
GRANT INSERT (id, email, password_hash, full_name, status, created_at, updated_at) 
    ON transaction_fraud_db.profiles TO 'fraud_app_user'@'localhost';
GRANT UPDATE (email, password_hash, full_name, status, updated_at) 
    ON transaction_fraud_db.profiles TO 'fraud_app_user'@'localhost';

-- OPERATIONAL DML TABLES
GRANT SELECT, INSERT, UPDATE ON transaction_fraud_db.accounts TO 'fraud_app_user'@'localhost';
GRANT SELECT, INSERT, UPDATE ON transaction_fraud_db.transactions TO 'fraud_app_user'@'localhost';
GRANT SELECT, INSERT, UPDATE ON transaction_fraud_db.fraud_alerts TO 'fraud_app_user'@'localhost';
GRANT SELECT, INSERT, UPDATE ON transaction_fraud_db.notifications TO 'fraud_app_user'@'localhost';

-- APPEND-ONLY & QUERY TABLES
GRANT SELECT, INSERT ON transaction_fraud_db.ai_chat_history TO 'fraud_app_user'@'localhost';
GRANT SELECT, INSERT ON transaction_fraud_db.investigation_notes TO 'fraud_app_user'@'localhost';

FLUSH PRIVILEGES;
*/

