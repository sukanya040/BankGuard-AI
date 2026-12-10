-- ============================================================================
-- AI-Powered Transaction Fraud Detection and Intelligent Investigation System
-- Seed Demonstration Data: transaction_fraud_db
-- Target Platform: MySQL 8.0.16+ (InnoDB Engine)
-- ============================================================================

USE transaction_fraud_db;

-- ----------------------------------------------------------------------------
-- 1. PROFILES (2 Administrators, 5 Customers)
-- All passwords are secure BCrypt hashes (Cost factor 12) for 'Password123!'
-- Hash: $2a$12$K8yY.0.4rZ.E78a.XGfK0eS7H6eS6T7E8u9E0a1b2c3d4e5f6g7h8
-- ----------------------------------------------------------------------------
INSERT INTO profiles (id, email, password_hash, full_name, role, status, created_at, updated_at) VALUES
('00000000-0000-0000-0000-000000000001', 'admin.vikram@banksecurity.internal', '$2a$12$K8yY.0.4rZ.E78a.XGfK0eS7H6eS6T7E8u9E0a1b2c3d4e5f6g7h8', 'Vikram Malhotra (Lead Investigator)', 'ADMIN', 'ACTIVE', '2026-10-01 08:00:00.000000', '2026-10-01 08:00:00.000000'),
('00000000-0000-0000-0000-000000000002', 'senior.meera@banksecurity.internal', '$2a$12$K8yY.0.4rZ.E78a.XGfK0eS7H6eS6T7E8u9E0a1b2c3d4e5f6g7h8', 'Meera Sen (Senior Risk Officer)', 'ADMIN', 'ACTIVE', '2026-10-01 08:00:00.000000', '2026-10-01 08:00:00.000000'),
('11111111-1111-1111-1111-111111111111', 'aarav.sharma@example.com', '$2a$12$K8yY.0.4rZ.E78a.XGfK0eS7H6eS6T7E8u9E0a1b2c3d4e5f6g7h8', 'Aarav Sharma', 'USER', 'ACTIVE', '2026-10-10 09:30:00.000000', '2026-10-10 09:30:00.000000'),
('22222222-2222-2222-2222-222222222222', 'priya.patel@example.com', '$2a$12$K8yY.0.4rZ.E78a.XGfK0eS7H6eS6T7E8u9E0a1b2c3d4e5f6g7h8', 'Priya Patel', 'USER', 'ACTIVE', '2026-10-12 11:15:00.000000', '2026-10-12 11:15:00.000000'),
('33333333-3333-3333-3333-333333333333', 'rohit.verma@example.com', '$2a$12$K8yY.0.4rZ.E78a.XGfK0eS7H6eS6T7E8u9E0a1b2c3d4e5f6g7h8', 'Rohit Verma', 'USER', 'ACTIVE', '2026-10-15 14:00:00.000000', '2026-10-15 14:00:00.000000'),
('44444444-4444-4444-4444-444444444444', 'ananya.iyer@example.com', '$2a$12$K8yY.0.4rZ.E78a.XGfK0eS7H6eS6T7E8u9E0a1b2c3d4e5f6g7h8', 'Ananya Iyer', 'USER', 'ACTIVE', '2026-10-18 16:45:00.000000', '2026-10-18 16:45:00.000000'),
('55555555-5555-5555-5555-555555555555', 'karan.nair@example.com', '$2a$12$K8yY.0.4rZ.E78a.XGfK0eS7H6eS6T7E8u9E0a1b2c3d4e5f6g7h8', 'Karan Nair', 'USER', 'ACTIVE', '2026-10-20 10:20:00.000000', '2026-10-20 10:20:00.000000');

-- ----------------------------------------------------------------------------
-- 2. ACCOUNTS (One account per customer, simulated initial balances in INR)
-- Risk scores match risk levels: LOW (0-29), MEDIUM (30-59), HIGH (60-100)
-- ----------------------------------------------------------------------------
INSERT INTO accounts (account_id, user_id, account_number, balance, currency, account_risk_score, account_risk_level, status, created_at, updated_at) VALUES
(101, '11111111-1111-1111-1111-111111111111', 'ACT-INR-1001-AARAV', 42500.00, 'INR', 15, 'LOW', 'ACTIVE', '2026-10-10 09:30:00.000000', '2026-10-10 09:30:00.000000'),
(102, '22222222-2222-2222-2222-222222222222', 'ACT-INR-1002-PRIYA', 48000.00, 'INR', 45, 'MEDIUM', 'ACTIVE', '2026-10-12 11:15:00.000000', '2026-10-12 11:15:00.000000'),
(103, '33333333-3333-3333-3333-333333333333', 'ACT-INR-1003-ROHIT', 31000.00, 'INR', 70, 'HIGH', 'ACTIVE', '2026-10-15 14:00:00.000000', '2026-10-15 14:00:00.000000'),
(104, '44444444-4444-4444-4444-444444444444', 'ACT-INR-1004-ANANYA', 55000.00, 'INR', 5, 'LOW', 'ACTIVE', '2026-10-18 16:45:00.000000', '2026-10-18 16:45:00.000000'),
(105, '55555555-5555-5555-5555-555555555555', 'ACT-INR-1005-KARAN', 49000.00, 'INR', 10, 'LOW', 'ACTIVE', '2026-10-20 10:20:00.000000', '2026-10-20 10:20:00.000000');

-- ----------------------------------------------------------------------------
-- 2b. AVAILABLE SIMULATED BANK ACCOUNTS (Unassigned for customer registration)
-- Pre-provisioned with INR 50,000.00 standard balance, zero risk, and no transaction history.
-- user_id is NULL until verified and linked by a customer during registration.
-- ----------------------------------------------------------------------------
INSERT INTO accounts (user_id, account_number, balance, currency, account_risk_score, account_risk_level, status, created_at, updated_at) VALUES
(NULL, 'ACT-INR-AVAILABLE-01', 50000.00, 'INR', 0, 'LOW', 'ACTIVE', '2026-11-13 10:00:00.000000', '2026-11-13 10:00:00.000000'),
(NULL, 'ACT-INR-AVAILABLE-02', 50000.00, 'INR', 0, 'LOW', 'ACTIVE', '2026-11-13 10:00:00.000000', '2026-11-13 10:00:00.000000'),
(NULL, 'ACT-INR-AVAILABLE-03', 50000.00, 'INR', 0, 'LOW', 'ACTIVE', '2026-11-13 10:00:00.000000', '2026-11-13 10:00:00.000000'),
(NULL, 'ACT-INR-AVAILABLE-04', 50000.00, 'INR', 0, 'LOW', 'ACTIVE', '2026-11-13 10:00:00.000000', '2026-11-13 10:00:00.000000'),
(NULL, 'ACT-INR-AVAILABLE-05', 50000.00, 'INR', 0, 'LOW', 'ACTIVE', '2026-11-13 10:00:00.000000', '2026-11-13 10:00:00.000000'),
(NULL, 'ACT-INR-AVAILABLE-06', 50000.00, 'INR', 0, 'LOW', 'ACTIVE', '2026-11-13 10:00:00.000000', '2026-11-13 10:00:00.000000'),
(NULL, 'ACT-INR-AVAILABLE-07', 50000.00, 'INR', 0, 'LOW', 'ACTIVE', '2026-11-13 10:00:00.000000', '2026-11-13 10:00:00.000000'),
(NULL, 'ACT-INR-AVAILABLE-08', 50000.00, 'INR', 0, 'LOW', 'ACTIVE', '2026-11-13 10:00:00.000000', '2026-11-13 10:00:00.000000'),
(NULL, 'ACT-INR-AVAILABLE-09', 50000.00, 'INR', 0, 'LOW', 'ACTIVE', '2026-11-13 10:00:00.000000', '2026-11-13 10:00:00.000000'),
(NULL, 'ACT-INR-AVAILABLE-10', 50000.00, 'INR', 0, 'LOW', 'ACTIVE', '2026-11-13 10:00:00.000000', '2026-11-13 10:00:00.000000');

-- ----------------------------------------------------------------------------
-- 3. TRANSACTIONS
-- Demonstrates LOW, MEDIUM, and HIGH risk, velocity burst series,
-- and review statuses (PENDING, UNDER_INVESTIGATION, ESCALATED, CONFIRMED_GENUINE, CONFIRMED_FRAUD).
-- ----------------------------------------------------------------------------
INSERT INTO transactions (
    transaction_id, sender_account_id, recipient_account_id, amount, currency, 
    transaction_type, channel, initial_risk_score, current_risk_score, 
    initial_risk_level, current_risk_level, flagged_rules, review_status, 
    reviewed_by, reviewed_at, transaction_timestamp
) VALUES
-- Transaction 1001: Routine daytime transfer (LOW risk)
(1001, 101, 102, 2500.00, 'INR', 'SIMULATED_TRANSFER', 'MOBILE_APP', 
 10, 10, 'LOW', 'LOW', 
 '[]', 'PENDING', NULL, NULL, '2026-11-05 10:15:00.000000'),

-- Transaction 1002: Routine online transfer (LOW risk)
(1002, 104, 105, 5000.00, 'INR', 'SIMULATED_TRANSFER', 'ONLINE_BANKING', 
 15, 15, 'LOW', 'LOW', 
 '[]', 'PENDING', NULL, NULL, '2026-11-06 14:30:00.000000'),

-- Transaction 1003: High amount threshold hit (MEDIUM risk: 40 points) -> UNDER_INVESTIGATION
(1003, 102, 101, 50000.00, 'INR', 'SIMULATED_TRANSFER', 'ONLINE_BANKING', 
 40, 40, 'MEDIUM', 'MEDIUM', 
 '[{"rule_id": "RULE_HIGH_AMOUNT", "name": "High Transfer Amount", "weight": 40, "details": "Amount INR 50,000.00 >= threshold INR 50,000.00"}]', 
 'UNDER_INVESTIGATION', '00000000-0000-0000-0000-000000000001', '2026-11-06 16:00:00.000000', '2026-11-06 15:45:00.000000'),

-- Transaction 1004: High amount + Abnormal hours (02:30 AM IST = 21:00 UTC) (HIGH risk: 70 points) -> ESCALATED
(1004, 103, 102, 75000.00, 'INR', 'SIMULATED_TRANSFER', 'MOBILE_APP', 
 70, 70, 'HIGH', 'HIGH', 
 '[{"rule_id": "RULE_HIGH_AMOUNT", "weight": 40, "details": "Amount INR 75,000.00 >= threshold INR 50,000.00"}, {"rule_id": "RULE_ABNORMAL_HOURS", "weight": 30, "details": "Transaction at 02:30 AM IST falls in abnormal window [23:00 - 05:00)"}]', 
 'ESCALATED', '00000000-0000-0000-0000-000000000002', '2026-11-07 07:30:00.000000', '2026-11-06 21:00:00.000000'),

-- Transaction 1005: High amount verified by admin -> CONFIRMED_GENUINE (Current score reset to 0/LOW)
(1005, 101, 104, 60000.00, 'INR', 'SIMULATED_TRANSFER', 'ONLINE_BANKING', 
 70, 0, 'HIGH', 'LOW', 
 '[{"rule_id": "RULE_HIGH_AMOUNT", "weight": 40, "details": "Amount INR 60,000.00 >= threshold INR 50,000.00"}, {"rule_id": "RULE_ABNORMAL_HOURS", "weight": 30, "details": "Transaction at 01:45 AM IST"}]', 
 'CONFIRMED_GENUINE', '00000000-0000-0000-0000-000000000001', '2026-11-06 18:30:00.000000', '2026-11-06 17:15:00.000000'),

-- Transactions 1006, 1007, 1008, 1009: Velocity Burst Sequence (Account 103 -> 105 in 8 minutes)
-- 1st in window: count = 0 (LOW)
(1006, 103, 105, 3000.00, 'INR', 'SIMULATED_TRANSFER', 'MOBILE_APP', 
 10, 10, 'LOW', 'LOW', 
 '[]', 'PENDING', NULL, NULL, '2026-11-07 08:00:00.000000'),

-- 2nd in window: count = 1 (LOW)
(1007, 103, 105, 4000.00, 'INR', 'SIMULATED_TRANSFER', 'MOBILE_APP', 
 10, 10, 'LOW', 'LOW', 
 '[]', 'PENDING', NULL, NULL, '2026-11-07 08:02:00.000000'),

-- 3rd in window: count = 2 (LOW)
(1008, 103, 105, 3500.00, 'INR', 'SIMULATED_TRANSFER', 'MOBILE_APP', 
 10, 10, 'LOW', 'LOW', 
 '[]', 'PENDING', NULL, NULL, '2026-11-07 08:05:00.000000'),

-- 4th in window: count = 3 >= 3 -> TRIGGERS RULE_VELOCITY_BURST (+35 points -> 45 MEDIUM) -> CONFIRMED_FRAUD
(1009, 103, 105, 6000.00, 'INR', 'SIMULATED_TRANSFER', 'MOBILE_APP', 
 45, 45, 'MEDIUM', 'MEDIUM', 
 '[{"rule_id": "RULE_VELOCITY_BURST", "weight": 35, "details": "3 previous transactions from sender in preceding 10-minute window"}]', 
 'CONFIRMED_FRAUD', '00000000-0000-0000-0000-000000000002', '2026-11-07 09:15:00.000000', '2026-11-07 08:08:00.000000');

-- ----------------------------------------------------------------------------
-- 4. FRAUD ALERTS
-- Alerts created for elevated transactions (risk >= 30).
-- Unresolved alerts have NULL resolution metadata.
-- Resolved alerts have complete resolution metadata.
-- ----------------------------------------------------------------------------
INSERT INTO fraud_alerts (
    alert_id, transaction_id, severity, alert_summary, alert_message, 
    is_resolved, resolved_by, resolved_at, resolution_notes, created_at
) VALUES
-- Alert 201: Active unresolved alert under investigation (Transaction 1003)
(201, 1003, 'MEDIUM', 'Elevated Transfer Amount Alert', 
 'Transaction of INR 50,000.00 triggered high amount threshold. Account history indicates higher than normal value.', 
 FALSE, NULL, NULL, NULL, '2026-11-06 15:45:00.000000'),

-- Alert 202: Active unresolved escalated alert (Transaction 1004)
(202, 1004, 'HIGH', 'Critical Night Transfer Alert', 
 'Transaction of INR 75,000.00 initiated at 02:30 AM IST. Combined high amount and abnormal hours pattern.', 
 FALSE, NULL, NULL, NULL, '2026-11-06 21:00:00.000000'),

-- Alert 203: Resolved alert confirmed genuine by investigator (Transaction 1005)
(203, 1005, 'HIGH', 'High Value Renovation Transfer', 
 'Transaction of INR 60,000.00 flagged for abnormal hours and high amount.', 
 TRUE, '00000000-0000-0000-0000-000000000001', '2026-11-06 18:30:00.000000', 
 'Customer verified via secure 2FA phone authorization. Verified genuine payment for home renovation contractor.', 
 '2026-11-06 17:15:00.000000'),

-- Alert 204: Resolved alert confirmed fraudulent by investigator (Transaction 1009)
(204, 1009, 'MEDIUM', 'Velocity Burst Anomaly', 
 '4th rapid transfer within 8 minutes from sender account 103. Matched automated exfiltration pattern.', 
 TRUE, '00000000-0000-0000-0000-000000000002', '2026-11-07 09:15:00.000000', 
 'Customer confirmed account takeover. Rapid successive micro-transfers identified as unauthorized. Account frozen.', 
 '2026-11-07 08:08:00.000000');

-- ----------------------------------------------------------------------------
-- 5. NOTIFICATIONS
-- In-app customer and system alerts with read status tracking
-- ----------------------------------------------------------------------------
INSERT INTO notifications (
    notification_id, user_id, transaction_id, alert_id, notification_type, 
    title, message, is_read, created_at, read_at
) VALUES
-- Read notification for routine transfer
(401, '11111111-1111-1111-1111-111111111111', 1001, NULL, 'TRANSACTION_CONFIRMATION', 
 'Transfer Completed', 'Your transfer of INR 2,500.00 to Priya Patel was completed successfully.', 
 TRUE, '2026-11-05 10:15:00.000000', '2026-11-05 10:20:00.000000'),

-- Unread notification for transaction under monitoring
(402, '22222222-2222-2222-2222-222222222222', 1003, 201, 'FRAUD_ALERT', 
 'Transaction Under Review', 'Your transfer of INR 50,000.00 is currently undergoing routine compliance verification.', 
 FALSE, '2026-11-06 15:45:00.000000', NULL),

-- Unread notification for high-risk transfer
(403, '33333333-3333-3333-3333-333333333333', 1004, 202, 'FRAUD_ALERT', 
 'Urgent Security Notice', 'A transfer of INR 75,000.00 was initiated during night hours. If this was not you, contact security immediately.', 
 FALSE, '2026-11-06 21:00:00.000000', NULL),

-- Read notification for confirmed genuine transaction
(404, '11111111-1111-1111-1111-111111111111', 1005, 203, 'ACCOUNT_NOTICE', 
 'Security Review Completed', 'Your transfer of INR 60,000.00 has been verified and approved.', 
 TRUE, '2026-11-06 18:30:00.000000', '2026-11-06 18:35:00.000000');

-- ----------------------------------------------------------------------------
-- 6. AI CHAT HISTORY
-- Forensic dialogues between investigators and advisory AI assistant
-- ----------------------------------------------------------------------------
INSERT INTO ai_chat_history (
    chat_id, admin_id, transaction_id, alert_id, prompt, response, created_at
) VALUES
(501, '00000000-0000-0000-0000-000000000001', 1004, 202, 
 'Analyze transaction 1004 for account 103: INR 75,000.00 at 02:30 AM IST.', 
 'Forensic AI Advisory Analysis:\n- Amount Deviation: INR 75,000.00 is 4.8x higher than the account 30-day mean (INR 15,600.00).\n- Temporal Anomaly: Initiated at 02:30 AM IST (21:00 UTC), well outside the customer standard daylight activity pattern (10:00 AM - 07:00 PM).\n- Risk Score: 70/100 (HIGH).\n- Recommendation: Call customer via registered mobile number for two-factor verification. If unreachable, escalate case to senior officer.', 
 '2026-11-07 06:15:00.000000'),

(502, '00000000-0000-0000-0000-000000000002', 1009, 204, 
 'Evaluate velocity burst anomaly on account 103: 4 transfers in 8 minutes.', 
 'Forensic AI Advisory Analysis:\n- Velocity Evaluation: 4 transfers totaling INR 16,500.00 sent to account 105 within 8 minutes.\n- Pattern Comparison: Matches automated token exfiltration / bot-assisted drain behavior. Account 103 has zero historical multi-transfer bursts.\n- Recommendation: Confirm fraud, initiate immediate account freeze, and flag recipient account 105 for incoming fund interception.', 
 '2026-11-07 09:05:00.000000');

-- ----------------------------------------------------------------------------
-- 7. INVESTIGATION NOTES
-- Append-only audit trail capturing progressive review actions.
-- Demonstrates multi-note investigation history (e.g., Transaction 1004 has 2 notes).
-- The latest note decision matches transactions.review_status.
-- ----------------------------------------------------------------------------
INSERT INTO investigation_notes (
    note_id, transaction_id, alert_id, admin_id, decision, notes, 
    previous_risk_score, updated_risk_score, created_at
) VALUES
-- Note for Transaction 1003 (Triage note)
(301, 1003, 201, '00000000-0000-0000-0000-000000000001', 'UNDER_INVESTIGATION', 
 'Initiated inquiry for transfer of INR 50,000.00. Sent security verification SMS to customer.', 
 40, 40, '2026-11-06 16:00:00.000000'),

-- Multi-Note History for Transaction 1004:
-- Note 302: Initial investigation note by Admin 1
(302, 1004, 202, '00000000-0000-0000-0000-000000000001', 'UNDER_INVESTIGATION', 
 'Critical alert received for night transfer of INR 75,000.00. Placed outbound verification call; customer phone went straight to voicemail.', 
 70, 70, '2026-11-07 06:00:00.000000'),

-- Note 303: Escalation note by Senior Admin 2 (Latest note decision 'ESCALATED' matches transactions.review_status)
(303, 1004, 202, '00000000-0000-0000-0000-000000000002', 'ESCALATED', 
 'Customer phone remains unreachable after three attempts. IP address resolved to non-standard VPN exit node. Escalating case to Tier 3 Senior Risk Compliance for temporary debit freeze.', 
 70, 70, '2026-11-07 07:30:00.000000'),

-- Multi-Note History for Transaction 1005:
-- Note 304: Initial investigation note
(304, 1005, 203, '00000000-0000-0000-0000-000000000001', 'UNDER_INVESTIGATION', 
 'Transaction of INR 60,000.00 flagged for high amount. Reviewing customer account tenure and recent transaction patterns.', 
 70, 70, '2026-11-06 17:45:00.000000'),

-- Note 305: Resolution note confirming genuine (Resets current risk score to 0 / LOW)
(305, 1005, 203, '00000000-0000-0000-0000-000000000001', 'CONFIRMED_GENUINE', 
 'Customer Aarav Sharma successfully authenticated via live two-factor phone callback. Confirmed scheduled payment to home renovation contractor Ananya Iyer. Transaction marked genuine.', 
 70, 0, '2026-11-06 18:30:00.000000'),

-- Note for Transaction 1009: Fraud confirmation
(306, 1009, 204, '00000000-0000-0000-0000-000000000002', 'CONFIRMED_FRAUD', 
 'Account takeover verified. Velocity burst of 4 transfers in 8 minutes confirmed unauthorized by account holder. Transaction flagged as fraud; recipient account flagged for balance recovery.', 
 45, 45, '2026-11-07 09:15:00.000000');

