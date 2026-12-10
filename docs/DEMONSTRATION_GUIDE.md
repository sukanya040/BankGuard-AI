# BankGuard AI — Evaluator Demonstration Guide

> [!NOTE]
> **Simulation Notice:** BankGuard AI is an academic demonstration platform for fraud detection algorithms and forensic investigation. All transactions, balances, and accounts are simulated in Indian Rupees (INR) and are not intended for real-world financial operations.

This guide outlines the recommended step-by-step presentation sequence for demonstrating the **AI-Powered Transaction Fraud Detection and Intelligent Investigation System** to evaluators.

---

## Pre-Demonstration Setup & Credential Guidance

### 1. Configure MySQL Environment (PowerShell)
```powershell
$env:MYSQL_HOST = "localhost"
$env:MYSQL_PORT = "3306"
$env:MYSQL_DATABASE = "transaction_fraud_db"
$env:MYSQL_USERNAME = "fraud_app_user"
$env:MYSQL_PASSWORD = "<your-mysql-password>"

# Optional: Google Gemini API Key
$env:AI_API_KEY = "<your-gemini-api-key>"
```

### 2. Demo Account Credential Preparation
- **Customer Workflow:** Evaluators should use the built-in **Customer Registration form** (`RegisterView.fxml`). This verifies real-time BCrypt cost-12 hashing and atomic initial account provisioning with **₹50,000.00 INR**.
- **Administrator Workflow:** The records in `seed_data_mysql.sql` contain synthetic placeholder hashes. To log in as the lead investigator `admin.vikram@banksecurity.internal` using `Password123!`, execute this one-time DBA command in MySQL as root/DBA before launching:
  ```sql
  UPDATE transaction_fraud_db.profiles 
  SET password_hash = '$2a$12$fgfOO8.t19OytQxc1kRh1e5nPnd8qZJkee4UwN2WYmsiEI7Fcvbbe' 
  WHERE email = 'admin.vikram@banksecurity.internal';
  ```

### 3. Launch Desktop Application
```powershell
java -cp "target/classes;target/dependency/*" com.frauddetection.ui.Launcher
```
*(Or alternatively: `mvn javafx:run`)*

---

## Demonstration Sequence

### Step 1: User Registration & Atomic Account Provisioning
1. Click **"New customer? Open an account"** on the login screen.
2. Register a new customer:
   - **Full Name:** `Rahul Sharma`
   - **Email:** `rahul.sharma@example.com`
   - **Password:** `Password123!`
   - **Confirm Password:** `Password123!`
3. Click **"Create Account"**:
   - Point out the instant confirmation dialog welcoming Rahul.
   - **Key Architectural Highlight:** The customer profile and simulated bank account with **₹50,000.00 INR** balance are provisioned **atomically** in a single database transaction.
   - **Security Highlight:** The user is strictly assigned role `USER`. Database column-level grants prevent normal application clients from assigning `ADMIN`.

---

### Step 2: Customer Online Banking Experience
1. **Customer Dashboard (`UserDashboardView.fxml`):**
   - Point out the account summary card: Balance `₹ 50,000.00`, masked account number (`ACT-INR-••••-XXXX`), and `LOW RISK` badge.
2. **Execute a Routine Low-Risk Transfer:**
   - **Recipient Account:** `ACT-INR-1002-PRIYA` (seed account)
   - **Amount:** `2500.00`
   - **Description:** `Utility payment`
   - Click **"Send Transfer"**.
   - Observe: Transfer succeeds instantly, balance drops to `₹ 47,500.00`, and transaction ledger records score `0` (`LOW RISK`).
3. **Inspect Customer-Safe Notifications:**
   - Point out the inbox notification: "Transfer Sent: INR 2,500.00".
   - **Privacy Highlight:** Customers see their transaction status and risk score, but internal fraud engine rule weights and investigator notes are **never** visible to normal customers.

---

### Step 3: Triggering Fraud Detection (Zero-Disruption Architecture)
1. **Trigger Rule 1 — High Amount Threshold ($\ge ₹50,000.00$):**
   - In Rahul's dashboard, register or credit another customer, or send a transfer of `45000.00` (which triggers when combined) or log in as a provisioned account with $\ge ₹50,000.00$ balance.
   - Transfer `50000.00` to `ACT-INR-1005-KARAN`.
   - **Crucial Architecture Point for Instructor:** The transfer is **NOT BLOCKED OR HELD**. It processes immediately to ensure uninterrupted banking, but is flagged with score `40` (`MEDIUM RISK`) and review status `PENDING`.
2. **Trigger Rule 3 — Velocity Burst ($\ge 3$ transfers in 10 minutes):**
   - Send 3 quick successive transfers of `1000.00` each.
   - On the 3rd transfer, the velocity burst rule triggers (+35 points), automatically generating a fraud alert.

---

### Step 4: Administrator Security Operations Console
1. Log out of customer view and log in as an Administrator:
   - **Email:** `admin.vikram@banksecurity.internal`
   - **Password:** `Password123!` (activated via DBA hash above)
2. **Admin Dashboard (`AdminDashboardView.fxml`):**
   - Show system-wide summary metrics:
     - Total Accounts, Total Transactions, Unresolved Alerts, High-Risk Transactions.
   - Point out the **Fraud Alerts Table**:
     - Displays newly triggered alerts with `Severity`, `Risk Score`, and `Review Status` (`PENDING`).
     - Check the **"Show Unresolved Only"** filter.

---

### Step 5: Deep Forensic Investigation Dossier & AI Assistant
1. Select the flagged ₹50,000.00 transaction and click **"Investigate Case"**.
2. **Forensic Dossier (`InvestigationView.fxml`):**
   - **Dual Risk Assessment:** Highlight `Initial Score: 40 (MEDIUM)` vs `Current Score: 40 (MEDIUM)`.
   - **Sender Profile:** Account balance, historical 30-day velocity, and account risk score.
   - **Counterparty Profile:** Recipient account details.
   - **Flagged Rules Breakdown:** Shows `RULE_HIGH_AMOUNT (+40)` with exact rule justification.
3. **Engage the Admin AI Assistant:**
   - In the AI panel, ask: *"Why was this transaction flagged and what are the main risk factors?"*
   - Observe the response: The AI summarizes grounded facts (amount ₹50,000, channel, flagged rules) in a clear forensic assessment.
   - **AI Limitation Highlight:** The AI acts strictly as an advisory decision-support tool. It **cannot** alter risk scores or modify database records.

---

### Step 6: Case Determination & Invariant Verification
1. **Attempt Blank Note Submission:**
   - Leave the notes field empty and attempt to record a decision.
   - Observe validation error: *"Investigation note is required before recording a decision."*
2. **Record Determination:**
   - Select Decision: **`CONFIRMED_GENUINE`**.
   - Enter Investigation Note: `Customer contacted via verified security phone line. Transaction confirmed as legitimate business equipment purchase.`
   - Click **"Record Determination"**.
3. **Verify the Core System Invariants:**
   - **Current Score Reset:** `Current Risk Score` drops to **0 (LOW)** and status changes to `CONFIRMED_GENUINE`.
   - **Initial Score Immutability:** `Initial Risk Score` remains permanently preserved at **40 (MEDIUM)** for compliance and model auditing.
   - **Application-Level Audit Trail Immutability:** Note is saved to `investigation_notes`. Database triggers prevent application-level update or deletion of forensic notes (while sufficiently privileged DBAs retain administrative DDL capabilities).

---

### Step 7: Security Boundary Demonstrations
1. **Customer RBAC Protection:**
   - Show that normal customer sessions cannot navigate to `/fxml/AdminDashboardView.fxml` or `/fxml/InvestigationView.fxml`. `RoleGuard` immediately denies unauthorized access.
2. **Least-Privilege Database Grants:**
   - Explain that `fraud_app_user` has column-level restrictions on `profiles`, preventing any user from assigning themselves `ADMIN`.

---

## Demonstration Summary Table for Evaluator

| Feature Demonstrated | Expected Behavior | Verification Status |
| :--- | :--- | :---: |
| **Atomic Registration** | Profile + Account (₹50,000) created in single transaction | Verified |
| **Zero-Disruption Execution** | Suspicious transfers complete immediately; not held | Verified |
| **Automated Fraud Scoring** | High Amount (+40), Abnormal Hours (+30), Velocity (+35) | Verified |
| **Customer Data Isolation** | Customers only see their own accounts and transfers | Verified |
| **Dual Risk Architecture** | Initial score immutable; Current score resets on Genuine | Verified |
| **Mandatory Case Notes** | Investigation decisions require non-empty forensic note | Verified |
| **Audit Immutability** | Database triggers block application-level update/delete | Verified |
| **Grounded AI Assistant** | Provides contextual advice grounded in telemetry | Verified |

