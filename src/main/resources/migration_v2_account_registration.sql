-- ============================================================================
-- Migration V2: Existing Bank Account Verification for Customer Registration
-- Target Platform: MySQL 8.0.16+ (InnoDB Engine)
-- Database: transaction_fraud_db
-- ============================================================================
--
-- PURPOSE:
-- 1. Safely modify accounts.user_id to allow NULL for unassigned bank accounts.
-- 2. Provision exactly 10 new unassigned simulated bank accounts for customer registration.
-- 3. Use database AUTO_INCREMENT for primary keys (NEVER hardcode account_id).
-- 4. Preserve all existing account records (accounts 101-105, 106-109, etc.), balances,
--    registered users, and transaction history.
-- 5. Guarantee idempotency: Safe to execute multiple times without creating duplicates.
--
-- ============================================================================

USE transaction_fraud_db;

-- ----------------------------------------------------------------------------
-- STEP 1: Safely modify accounts.user_id to allow NULL
-- Preserves fk_accounts_user (FOREIGN KEY) and uq_accounts_user_id (UNIQUE).
-- In MySQL InnoDB, UNIQUE constraints allow multiple NULL values.
-- Idempotent: Executing this repeatedly is safe and produces 0 warnings/errors.
-- ----------------------------------------------------------------------------
ALTER TABLE accounts MODIFY COLUMN user_id CHAR(36) NULL;

-- ----------------------------------------------------------------------------
-- STEP 2: Idempotently insert 10 simulated unassigned bank accounts
--
-- Safety Guarantees:
-- - AUTO_INCREMENT: account_id is omitted so MySQL generates unique IDs automatically.
-- - No Overwrite: Existing accounts (including IDs 106-109) are untouched.
-- - Idempotent: WHERE NOT EXISTS prevents duplicate rows on repeated executions.
-- - Unassigned: user_id is explicitly NULL until claimed during customer registration.
-- - Balance: ₹50,000.00 standard initial balance, currency INR, status ACTIVE.
-- - Risk: account_risk_score = 0, account_risk_level = 'LOW'.
-- ----------------------------------------------------------------------------
INSERT INTO accounts (user_id, account_number, balance, currency, account_risk_score, account_risk_level, status, created_at, updated_at)
SELECT seed.user_id, seed.account_number, seed.balance, seed.currency, seed.account_risk_score, seed.account_risk_level, seed.status, NOW(6), NOW(6)
FROM (
    SELECT NULL AS user_id, 'ACT-INR-AVAILABLE-01' AS account_number, 50000.00 AS balance, 'INR' AS currency, 0 AS account_risk_score, 'LOW' AS account_risk_level, 'ACTIVE' AS status
    UNION ALL SELECT NULL, 'ACT-INR-AVAILABLE-02', 50000.00, 'INR', 0, 'LOW', 'ACTIVE'
    UNION ALL SELECT NULL, 'ACT-INR-AVAILABLE-03', 50000.00, 'INR', 0, 'LOW', 'ACTIVE'
    UNION ALL SELECT NULL, 'ACT-INR-AVAILABLE-04', 50000.00, 'INR', 0, 'LOW', 'ACTIVE'
    UNION ALL SELECT NULL, 'ACT-INR-AVAILABLE-05', 50000.00, 'INR', 0, 'LOW', 'ACTIVE'
    UNION ALL SELECT NULL, 'ACT-INR-AVAILABLE-06', 50000.00, 'INR', 0, 'LOW', 'ACTIVE'
    UNION ALL SELECT NULL, 'ACT-INR-AVAILABLE-07', 50000.00, 'INR', 0, 'LOW', 'ACTIVE'
    UNION ALL SELECT NULL, 'ACT-INR-AVAILABLE-08', 50000.00, 'INR', 0, 'LOW', 'ACTIVE'
    UNION ALL SELECT NULL, 'ACT-INR-AVAILABLE-09', 50000.00, 'INR', 0, 'LOW', 'ACTIVE'
    UNION ALL SELECT NULL, 'ACT-INR-AVAILABLE-10', 50000.00, 'INR', 0, 'LOW', 'ACTIVE'
) AS seed
WHERE NOT EXISTS (
    SELECT 1 FROM accounts a WHERE a.account_number = seed.account_number
);

-- ----------------------------------------------------------------------------
-- STEP 3: Verification Queries (For MySQL Workbench execution)
-- ----------------------------------------------------------------------------

-- Query A: Verify that existing accounts 106-109 remain untouched and assigned
SELECT account_id, account_number, balance, currency, status, user_id, updated_at
FROM accounts
WHERE account_id IN (106, 107, 108, 109);

-- Query B: Verify that exactly 10 unassigned accounts are available with INR 50,000 balance
SELECT account_id, account_number, balance, currency, account_risk_score, account_risk_level, status, user_id
FROM accounts
WHERE user_id IS NULL
ORDER BY account_id ASC;

-- Query C: Confirm total count of available unassigned accounts (Expected: 10)
SELECT COUNT(*) AS total_available_unassigned_accounts
FROM accounts
WHERE user_id IS NULL;

-- Query D: Verify that available unassigned accounts have ZERO transaction history
SELECT a.account_id, a.account_number, COUNT(t.transaction_id) AS total_transactions
FROM accounts a
LEFT JOIN transactions t ON a.account_id = t.sender_account_id OR a.account_id = t.recipient_account_id
WHERE a.user_id IS NULL
GROUP BY a.account_id, a.account_number;
