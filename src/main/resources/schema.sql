-- ============================================================================
-- AI-Powered Transaction Fraud Detection and Intelligent Investigation System
-- Database Schema for Supabase PostgreSQL
-- ============================================================================

CREATE SCHEMA IF NOT EXISTS public;

-- ############################################################################
-- SECTION 1: TABLES AND INDEXES
-- (Lines 5 to 114)
-- ############################################################################

-- 1. Profiles Table (Application-level roles for Supabase auth.users)
CREATE TABLE IF NOT EXISTS public.profiles (
    id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    full_name VARCHAR(100) NOT NULL,
    email VARCHAR(150) UNIQUE NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'USER' CHECK (role IN ('USER', 'ADMIN')),
    status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 2. Bank Accounts Table (Simulated Accounts in Indian Rupees - ₹)
CREATE TABLE IF NOT EXISTS public.accounts (
    account_id BIGSERIAL PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    account_number VARCHAR(34) UNIQUE NOT NULL,
    balance NUMERIC(15, 2) NOT NULL DEFAULT 50000.00 CHECK (balance >= 0),
    currency VARCHAR(3) NOT NULL DEFAULT 'INR',
    account_risk_score INT NOT NULL DEFAULT 10 CHECK (account_risk_score BETWEEN 0 AND 100),
    account_risk_level VARCHAR(10) NOT NULL DEFAULT 'LOW' CHECK (account_risk_level IN ('LOW', 'MEDIUM', 'HIGH')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 3. Transactions Table (Separate Initial and Current Assessments)
CREATE TABLE IF NOT EXISTS public.transactions (
    transaction_id BIGSERIAL PRIMARY KEY,
    sender_user_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    recipient_account VARCHAR(50) NOT NULL,
    amount NUMERIC(15, 2) NOT NULL CHECK (amount > 0),
    currency VARCHAR(3) NOT NULL DEFAULT 'INR',
    transaction_type VARCHAR(30) NOT NULL DEFAULT 'SIMULATED_TRANSFER',
    location_or_channel VARCHAR(100) NOT NULL DEFAULT 'ONLINE_BANKING',
    
    -- Immutable initial audit assessment (Guarded by trigger)
    initial_risk_score INT NOT NULL CHECK (initial_risk_score BETWEEN 0 AND 100),
    initial_risk_level VARCHAR(10) NOT NULL CHECK (initial_risk_level IN ('LOW', 'MEDIUM', 'HIGH')),
    
    -- Mutable current assessment (Updated to 0 / LOW if admin confirms genuine)
    current_risk_score INT NOT NULL CHECK (current_risk_score BETWEEN 0 AND 100),
    current_risk_level VARCHAR(10) NOT NULL CHECK (current_risk_level IN ('LOW', 'MEDIUM', 'HIGH')),
    
    review_status VARCHAR(30) NOT NULL DEFAULT 'UNREVIEWED' 
        CHECK (review_status IN ('UNREVIEWED', 'UNDER_INVESTIGATION', 'CONFIRMED_GENUINE', 'CONFIRMED_FRAUD')),
    detection_reasons JSONB DEFAULT '[]'::jsonb, -- Admin-only inspection data
    transaction_timestamp TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 4. Fraud Alerts Table (Created for transactions with risk score >= 30)
CREATE TABLE IF NOT EXISTS public.fraud_alerts (
    alert_id BIGSERIAL PRIMARY KEY,
    transaction_id BIGINT NOT NULL REFERENCES public.transactions(transaction_id) ON DELETE CASCADE,
    alert_level VARCHAR(10) NOT NULL CHECK (alert_level IN ('MEDIUM', 'HIGH')),
    alert_message TEXT NOT NULL,
    is_resolved BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    resolved_at TIMESTAMPTZ,
    resolved_by_admin_id UUID REFERENCES public.profiles(id)
);

-- 5. Notifications Table (In-app notifications for Users and Admins)
CREATE TABLE IF NOT EXISTS public.notifications (
    notification_id BIGSERIAL PRIMARY KEY,
    recipient_user_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    notification_type VARCHAR(30) NOT NULL CHECK (notification_type IN ('TRANSACTION_CONFIRMATION', 'FRAUD_ALERT', 'ACCOUNT_NOTICE')),
    title VARCHAR(150) NOT NULL,
    message TEXT NOT NULL,
    is_read BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 6. AI Chat History Table (Admin-Only Forensic Investigation Dialogues)
CREATE TABLE IF NOT EXISTS public.ai_chat_history (
    chat_id BIGSERIAL PRIMARY KEY,
    transaction_id BIGINT REFERENCES public.transactions(transaction_id) ON DELETE CASCADE,
    admin_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    sender_role VARCHAR(20) NOT NULL CHECK (sender_role IN ('ADMIN', 'AI_ASSISTANT')),
    message_text TEXT NOT NULL,
    evidence_snapshot JSONB DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 7. Investigation Notes Table (Permanent Audit Trail of Reviews & Scores)
CREATE TABLE IF NOT EXISTS public.investigation_notes (
    note_id BIGSERIAL PRIMARY KEY,
    transaction_id BIGINT NOT NULL REFERENCES public.transactions(transaction_id) ON DELETE CASCADE,
    admin_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    decision VARCHAR(30) NOT NULL CHECK (decision IN ('UNDER_INVESTIGATION', 'CONFIRMED_GENUINE', 'CONFIRMED_FRAUD')),
    notes TEXT NOT NULL,
    previous_risk_score INT NOT NULL,
    updated_risk_score INT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Performance Indexes
CREATE INDEX IF NOT EXISTS idx_transactions_sender ON public.transactions(sender_user_id);
CREATE INDEX IF NOT EXISTS idx_transactions_timestamp ON public.transactions(transaction_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_transactions_risk ON public.transactions(current_risk_level, review_status);
CREATE INDEX IF NOT EXISTS idx_alerts_unresolved ON public.fraud_alerts(is_resolved) WHERE is_resolved = FALSE;
CREATE INDEX IF NOT EXISTS idx_notifications_recipient ON public.notifications(recipient_user_id, is_read);
CREATE INDEX IF NOT EXISTS idx_ai_chat_tx ON public.ai_chat_history(transaction_id);
CREATE INDEX IF NOT EXISTS idx_accounts_user ON public.accounts(user_id);


-- ############################################################################
-- SECTION 2: FUNCTIONS AND TRIGGERS
-- (Lines 122 to 202)
-- ############################################################################

-- Function 1: Check if an authenticated user has the ADMIN role
CREATE OR REPLACE FUNCTION public.is_admin()
RETURNS BOOLEAN
LANGUAGE sql
SECURITY DEFINER
SET search_path = ''
AS $$
    SELECT COALESCE(
        (SELECT role = 'ADMIN' FROM public.profiles WHERE id = auth.uid()),
        FALSE
    );
$$;

-- Function 2: Provision profile & simulated INR account on new user signup
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    new_account_num text;
BEGIN
    -- 1. Create public profile (Enforce USER role; never trust client metadata for roles)
    INSERT INTO public.profiles (id, full_name, email, role, status)
    VALUES (
        NEW.id,
        COALESCE(NEW.raw_user_meta_data->>'full_name', 'Bank Customer'),
        NEW.email,
        'USER',
        'ACTIVE'
    );

    -- 2. Generate random 10-digit Indian IFSC/Account number
    new_account_num := 'IN76SBIN' || pg_catalog.lpad(pg_catalog.floor(pg_catalog.random() * 10000000000)::text, 10, '0');

    -- 3. Create simulated bank account with initial ₹50,000.00 balance
    INSERT INTO public.accounts (
        user_id, account_number, balance, currency, account_risk_score, account_risk_level
    ) VALUES (
        NEW.id,
        new_account_num,
        50000.00,
        'INR',
        10,
        'LOW'
    );

    RETURN NEW;
END;
$$;

-- Trigger 1: Bind user signup to handle_new_user
DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
    AFTER INSERT ON auth.users
    FOR EACH ROW
    EXECUTE FUNCTION public.handle_new_user();

-- Function 3: Guard initial_risk_score and initial_risk_level against tampering
CREATE OR REPLACE FUNCTION public.trg_enforce_immutable_initial_risk()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
    IF OLD.initial_risk_score IS DISTINCT FROM NEW.initial_risk_score OR
       OLD.initial_risk_level IS DISTINCT FROM NEW.initial_risk_level THEN
        RAISE EXCEPTION 'Audit Security Violation: initial_risk_score and initial_risk_level are immutable after initial assessment.';
    END IF;
    RETURN NEW;
END;
$$;

-- Trigger 2: Bind transaction update to initial risk immutability guard
DROP TRIGGER IF EXISTS trg_protect_initial_risk ON public.transactions;
CREATE TRIGGER trg_protect_initial_risk
    BEFORE UPDATE ON public.transactions
    FOR EACH ROW
    EXECUTE FUNCTION public.trg_enforce_immutable_initial_risk();


-- ############################################################################
-- SECTION 3: ROW LEVEL SECURITY (RLS) POLICIES
-- (Lines 210 to 251)
-- ############################################################################

ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.fraud_alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_chat_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.investigation_notes ENABLE ROW LEVEL SECURITY;

-- 1. Profiles: Users see own profile, Admins see all
DROP POLICY IF EXISTS "profiles_select_policy" ON public.profiles;
CREATE POLICY "profiles_select_policy" ON public.profiles
    FOR SELECT USING (id = auth.uid() OR public.is_admin());

-- 2. Accounts: Users see own account, Admins see all
DROP POLICY IF EXISTS "accounts_select_policy" ON public.accounts;
CREATE POLICY "accounts_select_policy" ON public.accounts
    FOR SELECT USING (user_id = auth.uid() OR public.is_admin());

-- 3. Transactions: Users see own transactions, Admins see all
DROP POLICY IF EXISTS "transactions_select_policy" ON public.transactions;
CREATE POLICY "transactions_select_policy" ON public.transactions
    FOR SELECT USING (sender_user_id = auth.uid() OR public.is_admin());

-- 4. Fraud Alerts: Admins only
DROP POLICY IF EXISTS "alerts_admin_policy" ON public.fraud_alerts;
CREATE POLICY "alerts_admin_policy" ON public.fraud_alerts
    FOR ALL USING (public.is_admin());

-- 5. Notifications: Users see own notifications, Admins see all
DROP POLICY IF EXISTS "notifications_select_policy" ON public.notifications;
CREATE POLICY "notifications_select_policy" ON public.notifications
    FOR SELECT USING (recipient_user_id = auth.uid() OR public.is_admin());

-- 6. AI Chat History: Admins only
DROP POLICY IF EXISTS "ai_chat_admin_policy" ON public.ai_chat_history;
CREATE POLICY "ai_chat_admin_policy" ON public.ai_chat_history
    FOR ALL USING (public.is_admin());

-- 7. Investigation Notes: Admins only
DROP POLICY IF EXISTS "notes_admin_policy" ON public.investigation_notes;
CREATE POLICY "notes_admin_policy" ON public.investigation_notes
    FOR ALL USING (public.is_admin());
