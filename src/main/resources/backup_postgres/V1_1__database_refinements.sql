-- ============================================================================
-- MIGRATION V1.1: DATABASE REVIEW & AUDIT REFINEMENTS (SAFETY HARDENED)
-- AI-Powered Transaction Fraud Detection and Intelligent Investigation System
-- 
-- TRANSACTIONAL & NON-DESTRUCTIVE:
-- - Wrapped in an atomic BEGIN ... COMMIT block.
-- - No tables or records are dropped or deleted.
-- - Existing data remains intact.
-- ============================================================================

BEGIN;

-- ############################################################################
-- 1. FOREIGN KEY HARDENING & AUDIT PRESERVATION
-- Prevent accidental cascading deletion of transactions, fraud alerts, and audit notes.
-- ############################################################################

-- 1.1 Protect transactions from accidental deletion if profile is deleted
ALTER TABLE public.transactions
    DROP CONSTRAINT IF EXISTS transactions_sender_user_id_fkey;

ALTER TABLE public.transactions
    ADD CONSTRAINT transactions_sender_user_id_fkey 
        FOREIGN KEY (sender_user_id) REFERENCES public.profiles(id) ON DELETE RESTRICT;

-- 1.2 Protect fraud alerts from cascading deletion
ALTER TABLE public.fraud_alerts
    DROP CONSTRAINT IF EXISTS fraud_alerts_transaction_id_fkey;

ALTER TABLE public.fraud_alerts
    ADD CONSTRAINT fraud_alerts_transaction_id_fkey 
        FOREIGN KEY (transaction_id) REFERENCES public.transactions(transaction_id) ON DELETE RESTRICT;

-- 1.3 Protect investigation notes (permanent audit trail)
ALTER TABLE public.investigation_notes
    DROP CONSTRAINT IF EXISTS investigation_notes_transaction_id_fkey;

ALTER TABLE public.investigation_notes
    ADD CONSTRAINT investigation_notes_transaction_id_fkey 
        FOREIGN KEY (transaction_id) REFERENCES public.transactions(transaction_id) ON DELETE RESTRICT;

ALTER TABLE public.investigation_notes
    DROP CONSTRAINT IF EXISTS investigation_notes_admin_id_fkey;

ALTER TABLE public.investigation_notes
    ADD CONSTRAINT investigation_notes_admin_id_fkey 
        FOREIGN KEY (admin_id) REFERENCES public.profiles(id) ON DELETE RESTRICT;

-- 1.4 Protect AI chat history (preserve conversation if transaction is archived/removed)
ALTER TABLE public.ai_chat_history
    DROP CONSTRAINT IF EXISTS ai_chat_history_transaction_id_fkey;

ALTER TABLE public.ai_chat_history
    ADD CONSTRAINT ai_chat_history_transaction_id_fkey 
        FOREIGN KEY (transaction_id) REFERENCES public.transactions(transaction_id) ON DELETE SET NULL;

ALTER TABLE public.ai_chat_history
    DROP CONSTRAINT IF EXISTS ai_chat_history_admin_id_fkey;

ALTER TABLE public.ai_chat_history
    ADD CONSTRAINT ai_chat_history_admin_id_fkey 
        FOREIGN KEY (admin_id) REFERENCES public.profiles(id) ON DELETE RESTRICT;


-- ############################################################################
-- 2. NOTIFICATIONS ENHANCEMENT
-- Add optional links to related transactions and fraud alerts.
-- ############################################################################

ALTER TABLE public.notifications
    ADD COLUMN IF NOT EXISTS transaction_id BIGINT REFERENCES public.transactions(transaction_id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS alert_id BIGINT REFERENCES public.fraud_alerts(alert_id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_notifications_tx ON public.notifications(transaction_id);
CREATE INDEX IF NOT EXISTS idx_notifications_alert ON public.notifications(alert_id);


-- ############################################################################
-- 3. FRAUD ALERTS DEDUPLICATION & RESOLUTION AUDITING
-- ############################################################################

-- Add resolution notes column to fraud_alerts
ALTER TABLE public.fraud_alerts
    ADD COLUMN IF NOT EXISTS resolution_notes TEXT;

-- Enforce at most one unresolved alert per transaction
CREATE UNIQUE INDEX IF NOT EXISTS uq_active_alert_per_tx 
    ON public.fraud_alerts(transaction_id) 
    WHERE is_resolved = FALSE;


-- ############################################################################
-- 4. INVESTIGATION NOTES AUDIT RANGE CONSTRAINTS
-- Ensure recorded score changes remain strictly within the 0 to 100 boundary.
-- ############################################################################

ALTER TABLE public.investigation_notes
    DROP CONSTRAINT IF EXISTS chk_investigation_previous_score;

ALTER TABLE public.investigation_notes
    ADD CONSTRAINT chk_investigation_previous_score 
        CHECK (previous_risk_score BETWEEN 0 AND 100);

ALTER TABLE public.investigation_notes
    DROP CONSTRAINT IF EXISTS chk_investigation_updated_score;

ALTER TABLE public.investigation_notes
    ADD CONSTRAINT chk_investigation_updated_score 
        CHECK (updated_risk_score BETWEEN 0 AND 100);


-- ############################################################################
-- 5. AUTOMATIC TIMESTAMPS & TAMPER PROTECTION
-- Track update timestamps and protect created_at from modification.
-- ############################################################################

-- Add updated_at to transactions table
ALTER TABLE public.transactions
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP;

-- Secure trigger function: Updates updated_at and locks created_at
CREATE OR REPLACE FUNCTION public.set_updated_at()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
    NEW.updated_at = pg_catalog.clock_timestamp();
    -- Immutable created_at guarantee
    NEW.created_at = OLD.created_at;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_profiles_updated_at ON public.profiles;
CREATE TRIGGER trg_profiles_updated_at
    BEFORE UPDATE ON public.profiles
    FOR EACH ROW
    EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_accounts_updated_at ON public.accounts;
CREATE TRIGGER trg_accounts_updated_at
    BEFORE UPDATE ON public.accounts
    FOR EACH ROW
    EXECUTE FUNCTION public.set_updated_at();

-- For transactions, transaction_timestamp is the original immutable created_at
CREATE OR REPLACE FUNCTION public.set_transactions_updated_at()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
    NEW.updated_at = pg_catalog.clock_timestamp();
    -- Immutable transaction_timestamp guarantee
    NEW.transaction_timestamp = OLD.transaction_timestamp;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_transactions_updated_at ON public.transactions;
CREATE TRIGGER trg_transactions_updated_at
    BEFORE UPDATE ON public.transactions
    FOR EACH ROW
    EXECUTE FUNCTION public.set_transactions_updated_at();


-- ############################################################################
-- 6. IMMUTABLE AUDIT TRAIL PROTECTION (ROW & STATEMENT LEVEL)
-- Prevent modification, deletion, or truncation of investigation audit logs.
-- ############################################################################

-- Row-level protection against UPDATE and DELETE
CREATE OR REPLACE FUNCTION public.prevent_audit_tampering()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
    RAISE EXCEPTION 'Audit Security Violation: Investigation notes and audit logs cannot be modified or deleted.';
END;
$$;

DROP TRIGGER IF EXISTS trg_protect_audit_notes ON public.investigation_notes;
CREATE TRIGGER trg_protect_audit_notes
    BEFORE UPDATE OR DELETE ON public.investigation_notes
    FOR EACH ROW
    EXECUTE FUNCTION public.prevent_audit_tampering();

-- Statement-level protection against TRUNCATE
CREATE OR REPLACE FUNCTION public.prevent_audit_truncate()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
    RAISE EXCEPTION 'Audit Security Violation: TRUNCATE is strictly prohibited on audit trail table investigation_notes.';
END;
$$;

DROP TRIGGER IF EXISTS trg_protect_audit_notes_truncate ON public.investigation_notes;
CREATE TRIGGER trg_protect_audit_notes_truncate
    BEFORE TRUNCATE ON public.investigation_notes
    FOR EACH STATEMENT
    EXECUTE FUNCTION public.prevent_audit_truncate();


-- ############################################################################
-- 7. REFINED & SECURED ACCOUNT RISK CALCULATION
-- Measures actual variation, uses immutable initial_risk_level, 
-- and restricts execution privileges.
-- ############################################################################

CREATE OR REPLACE FUNCTION public.recalculate_account_risk(p_user_id UUID)
RETURNS TABLE (new_score INT, new_level VARCHAR)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    v_total_tx INT;
    v_med_tx INT;
    v_high_tx INT;
    v_1h_tx INT;
    v_s_flag NUMERIC;
    v_s_vel NUMERIC;
    v_s_amt NUMERIC;
    v_lambda_hourly NUMERIC;
    v_hist_mean NUMERIC;
    v_rmsd NUMERIC;
    v_vol_ratio NUMERIC;
    v_raw_score INT;
    v_final_score INT;
    v_final_level VARCHAR(10);
BEGIN
    -- 1. Historical 30-day baseline statistics (using immutable initial_risk_level)
    SELECT 
        COUNT(*),
        COUNT(*) FILTER (WHERE initial_risk_level = 'MEDIUM'),
        COUNT(*) FILTER (WHERE initial_risk_level = 'HIGH'),
        COALESCE(AVG(amount), 1.0)
    INTO v_total_tx, v_med_tx, v_high_tx, v_hist_mean
    FROM public.transactions
    WHERE sender_user_id = p_user_id
      AND transaction_timestamp >= (CURRENT_TIMESTAMP - INTERVAL '30 days');

    -- Edge Case 1: Brand new account with zero 30-day transactions
    IF v_total_tx = 0 THEN
        v_final_score := 10;
        v_final_level := 'LOW';
        
        UPDATE public.accounts
        SET account_risk_score = v_final_score,
            account_risk_level = v_final_level
        WHERE user_id = p_user_id;

        IF NOT FOUND THEN
            RAISE EXCEPTION 'Account not found for user ID: %', p_user_id;
        END IF;

        RETURN QUERY SELECT v_final_score, v_final_level;
        RETURN;
    END IF;

    -- 2. Component 1: Flagged Ratio Score (Weight: 40%)
    -- Evaluates immutable initial_risk_level to preserve historical risk indicators
    v_s_flag := LEAST(100.0, ((v_med_tx + (2.0 * v_high_tx)) / v_total_tx::NUMERIC) * 100.0);

    -- 3. Component 2: Transaction Velocity Anomaly Score (Weight: 30%)
    -- Compares past 1-hour transaction volume against the expected hourly baseline
    SELECT COUNT(*) INTO v_1h_tx
    FROM public.transactions
    WHERE sender_user_id = p_user_id
      AND transaction_timestamp >= (CURRENT_TIMESTAMP - INTERVAL '1 hour');

    v_lambda_hourly := v_total_tx::NUMERIC / 720.0;
    v_s_vel := LEAST(100.0, GREATEST(0.0, ((v_1h_tx - v_lambda_hourly) / (v_lambda_hourly + 1.0)) * 40.0));

    -- 4. Component 3: Amount Behaviour & Variation Score (Weight: 30%)
    -- Measures actual variation (Root Mean Squared Deviation of recent transactions
    -- from the 30-day historical baseline mean, normalized by historical mean)
    IF v_total_tx < 3 THEN
        v_s_amt := 10.0; -- Default baseline variation for sparse history
    ELSE
        SELECT COALESCE(SQRT(AVG(POWER(r.amount - v_hist_mean, 2))), 0.0)
        INTO v_rmsd
        FROM (
            SELECT amount FROM public.transactions
            WHERE sender_user_id = p_user_id
              AND transaction_timestamp >= (CURRENT_TIMESTAMP - INTERVAL '30 days')
            ORDER BY transaction_timestamp DESC
            LIMIT 5
        ) r;

        -- Relative dispersion / volatility ratio
        v_vol_ratio := v_rmsd / GREATEST(1.0, v_hist_mean);

        -- Map dispersion to amount risk tier (0-100)
        IF v_vol_ratio <= 0.5 THEN
            v_s_amt := 10.0;  -- Normal variation (within 50% deviation)
        ELSIF v_vol_ratio <= 1.5 THEN
            v_s_amt := 40.0;  -- Moderate variation
        ELSIF v_vol_ratio <= 3.0 THEN
            v_s_amt := 75.0;  -- Significant volatility
        ELSE
            v_s_amt := 100.0; -- Extreme volatility / spending shock
        END IF;
    END IF;

    -- 5. Raw Weighted Score (40% Flag History, 30% Velocity, 30% Amount Behaviour)
    v_raw_score := ROUND((0.40 * v_s_flag) + (0.30 * v_s_vel) + (0.30 * v_s_amt));

    -- Edge Case 2: Sparse history shrinkage (1 <= N < 3)
    IF v_total_tx < 3 THEN
        v_final_score := ROUND(((v_total_tx::NUMERIC / 3.0) * v_raw_score) + ((1.0 - (v_total_tx::NUMERIC / 3.0)) * 10.0));
    ELSE
        v_final_score := v_raw_score;
    END IF;

    -- Strict clamping to [0, 100]
    v_final_score := GREATEST(0, LEAST(100, v_final_score));

    -- Classify Level: LOW (0-29), MEDIUM (30-59), HIGH (60-100)
    IF v_final_score <= 29 THEN
        v_final_level := 'LOW';
    ELSIF v_final_score <= 59 THEN
        v_final_level := 'MEDIUM';
    ELSE
        v_final_level := 'HIGH';
    END IF;

    -- Update Account Record atomically
    UPDATE public.accounts
    SET account_risk_score = v_final_score,
        account_risk_level = v_final_level
    WHERE user_id = p_user_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Account not found for user ID: %', p_user_id;
    END IF;

    RETURN QUERY SELECT v_final_score, v_final_level;
END;
$$;

-- Secure execution permissions on the SECURITY DEFINER function:
-- Revoke from all public and standard web roles
REVOKE ALL ON FUNCTION public.recalculate_account_risk(UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.recalculate_account_risk(UUID) FROM anon;
REVOKE ALL ON FUNCTION public.recalculate_account_risk(UUID) FROM authenticated;

-- Grant execution exclusively to privileged administrative / backend roles
GRANT EXECUTE ON FUNCTION public.recalculate_account_risk(UUID) TO service_role;
GRANT EXECUTE ON FUNCTION public.recalculate_account_risk(UUID) TO postgres;

COMMIT;
