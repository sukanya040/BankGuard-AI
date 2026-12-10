# BankGuard AI — AI-Powered Transaction Fraud Detection & Intelligent Investigation System

> [!NOTE]
> **Project Classification:** Demonstration-Ready Academic & Educational Simulation.  
> This application is an educational proof-of-concept designed for academic demonstration of anti-fraud algorithms, forensic investigation workflows, and grounded AI decision support. It operates on simulated banking balances in Indian Rupees (INR) and is **not intended or certified for real-world financial transactions or production banking infrastructure**.

## 1. Project Overview & Objectives

**BankGuard AI** is an enterprise-grade prototype for financial crime compliance and transaction fraud detection developed in Java 17 and JavaFX 17 for MySQL 8.0. The system bridges automated real-time transaction scoring with a forensic investigation workflow and an integrated, grounded AI Assistant.

### Key Objectives
1. **Zero Transaction Disruption:** Suspicious transactions are never blocked or held in the critical execution path; financial transfers complete immediately while flagged transactions are routed asynchronously into the investigator queue.
2. **Dual-Persona Architecture:**
   - **Customer Portal:** Clean online banking interface for transfers, balance tracking, and customer-safe notifications.
   - **Administrator Security Operations Console:** Deep forensic telemetry, alert triage, transaction history, case notes, and decision recording.
3. **Dual Risk Assessment Invariant:** Initial risk scores and levels determined at transfer time remain permanent and immutable for historical auditing, while administrative reviews update mutable current risk scores.
4. **Defense-in-Depth Security:** Column-level privilege separation in MySQL, BCrypt password hashing (cost factor 12), Role-Based Access Control (RBAC), and customer data isolation.
5. **Grounded AI Assistance:** An admin-only investigation assistant grounded in database telemetry that provides contextual analysis without modifying records or overriding human oversight.

---

## 2. Technology Stack

| Layer | Component / Library | Version | Purpose |
| :--- | :--- | :--- | :--- |
| **Language** | Java SE | 17 LTS | Core application language (release 17 target) |
| **GUI Framework** | OpenJFX (JavaFX) | 17.0.10 | Desktop UI (Controls, FXML, Graphics) |
| **Database** | MySQL Server | 8.0.46 | Relational store, triggers, constraints |
| **Connection Pool** | HikariCP | 5.1.0 | High-performance JDBC connection pooling |
| **JSON Processing** | Google Gson | 2.10.1 | Serialization of flagged fraud rules |
| **Cryptography** | jBCrypt | 0.4 | Password hashing with BCrypt cost factor 12 |
| **Logging** | SLF4J + Logback | 2.0.12 / 1.4.14 | Structured application logging |
| **Build Tool** | Apache Maven | 3.10+ | Dependency management and build lifecycle |
| **AI Integration** | Google Gemini API | REST / v1beta | Contextual forensic assistance (optional) |

---

## 3. Architecture & Application Workflow

### 3.1 Layered Architecture
```
┌──────────────────────────────────────────────────────────────────┐
│                      JavaFX UI Layer                             │
│   MainApp / Launcher  ──►  ViewManager (Navigation & Security)  │
│   Controllers: Login, Register, UserDashboard, AdminDashboard,  │
│                InvestigationController                           │
└─────────────────────────────────┬────────────────────────────────┘
                                  │ Non-blocking Async Execution
                                  ▼
┌──────────────────────────────────────────────────────────────────┐
│                      Service Layer                               │
│   AuthService          ── Customer registration & login          │
│   TransferService      ── Atomic financial transfers & ledger    │
│   FraudRuleEngine      ── Heuristic multi-rule scoring           │
│   AccountRiskService   ── 30-day dynamic account risk scoring    │
│   InvestigationService ── Case review determinations & notes     │
│   AiAssistantService   ── Grounded forensic intelligence         │
└─────────────────────────────────┬────────────────────────────────┘
                                  │ JDBC Transactions
                                  ▼
┌──────────────────────────────────────────────────────────────────┐
│                      Data Access Layer (DAO)                     │
│   ProfileDAO, AccountDAO, TransactionDAO, FraudAlertDAO,         │
│   NotificationDAO, InvestigationNoteDAO, AiChatHistoryDAO        │
└─────────────────────────────────┬────────────────────────────────┘
                                  │ HikariCP Pool
                                  ▼
┌──────────────────────────────────────────────────────────────────┐
│                      MySQL 8.0 Database Engine                   │
│   7 Normalized Tables  │  3 Immutable Audit Triggers            │
│   CHECK Constraints    │  Column-Level Grants (Least Privilege)  │
└──────────────────────────────────────────────────────────────────┘
```

### 3.2 End-to-End Workflow
```
[Customer Initiates Transfer]
              │
              ▼
   Validate Balance & Recipient
              │
              ▼
   Execute Fraud Scoring Engine (Rules 1, 2, 3)
              │
              ▼
   Atomic Database Transaction:
     - Debit Sender Balance
     - Credit Recipient Balance
     - Insert Transaction Ledger (Review Status: PENDING)
     - If Risk Score >= 30: Generate FraudAlert & Admin Notification
     - Generate Customer-Safe Notifications (Debit/Credit)
              │
              ▼
   Return Transfer Result to Customer (Never Blocked)
              │
              ▼
[Admin Security Console]
              │
              ▼
   Triage Unresolved Fraud Alerts in Queue
              │
              ▼
   Open Detailed Investigation Dossier
              │
              ▼
   Consult Grounded AI Assistant (Advisory Telemetry)
              │
              ▼
   Record Mandatory Investigation Note & Decision:
     - CONFIRMED_GENUINE ──► Reset Current Risk Score to 0 (LOW)
                             (Initial Risk Score remains unchanged)
     - CONFIRMED_FRAUD   ──► Freeze/Flag and Record Determination
     - ESCALATED         ──► Route to Senior Risk Officers
     - UNDER_INVESTIGATION
```

---

## 4. Database Schema & Data Integrity

The database catalog is `transaction_fraud_db` operating on the MySQL InnoDB engine with `utf8mb4` character set.

### 4.1 Tables Summary

| Table | Primary Key | Description |
| :--- | :--- | :--- |
| `profiles` | `id` (CHAR 36) | User credentials, BCrypt hash, full name, role (`USER`, `ADMIN`), status (`ACTIVE`, `SUSPENDED`). |
| `accounts` | `account_id` (BIGINT) | Customer accounts, unique `user_id`, balance, currency (`INR`), dynamic account risk score (0–100) and level. |
| `transactions` | `transaction_id` (BIGINT) | Transfer ledger recording sender, recipient, amount, channel, initial risk score/level, current risk score/level, flagged rules JSON, and review status. |
| `fraud_alerts` | `alert_id` (BIGINT) | Flagged transaction alerts with severity (`MEDIUM`, `HIGH`), summary, message, and resolution state. |
| `notifications` | `notification_id` (BIGINT) | Customer and administrator notifications with read status and timestamps. |
| `investigation_notes` | `note_id` (BIGINT) | Forensic case notes, recorded determinations, and admin timestamps (append-only). |
| `ai_chat_history` | `chat_id` (BIGINT) | Auditable log of admin questions and AI assistant responses. |

### 4.2 Database Triggers (Application-Level Audit Trail Protection)
The database enforces append-only immutability at the DML level using three triggers:
1. `trg_prevent_investigation_notes_update`: Prevents any `UPDATE` on `investigation_notes` (SQLSTATE `45000`).
2. `trg_prevent_investigation_notes_delete`: Prevents any `DELETE` on `investigation_notes` (SQLSTATE `45000`).
3. `trg_prevent_initial_risk_update`: Prevents modification of `initial_risk_score` or `initial_risk_level` on `transactions` (SQLSTATE `45000`).

> [!IMPORTANT]
> **Trigger Scope & DBA Privilege Boundary:**  
> These triggers intercept and reject standard application-level SQL DML statements (`UPDATE`, `DELETE`) issued through application connections (such as `fraud_app_user`), protecting the forensic audit trail from application tampering. However, triggers do not and cannot prevent administrative DDL actions: a sufficiently privileged Database Administrator (DBA/root) possessing `SUPER`, `TRIGGER`, or DDL privileges can alter, disable, or drop triggers if required during database maintenance. Database administrators should restrict `TRIGGER` and `DDL` grants strictly to trusted DBA roles.

### 4.3 Least-Privilege Column Security
The standard application database account (`fraud_app_user`) intentionally has no `INSERT` or `UPDATE` grant on `profiles.role`.
- Public registrations emit SQL statements omitting `role`.
- MySQL schema automatically applies `DEFAULT 'USER'`.
- Any SQL injection or malicious client request attempting to insert `role = 'ADMIN'` is rejected at the database engine level (Error 1142).
- Administrator accounts are provisioned exclusively via trusted DBA setup scripts.

---

## 5. Fraud Detection Rules & Scoring Model

### 5.1 Real-Time Transaction Rules
Every transfer is evaluated against three deterministic heuristic rules:

| Rule ID | Rule Name | Condition | Risk Weight |
| :--- | :--- | :--- | :---: |
| `RULE_HIGH_AMOUNT` | High Transfer Amount | Transfer amount $\ge ₹50,000.00$ INR | **+40** |
| `RULE_ABNORMAL_HOURS` | Abnormal Transfer Window | Transfer initiated between 23:00 and 05:00 IST (`Asia/Kolkata`) | **+30** |
| `RULE_VELOCITY_BURST` | Rapid Velocity Burst | Sender initiated $\ge 3$ transfers in the previous 10 minutes | **+35** |

### 5.2 Transaction Risk Classification
The composite transaction risk score is bounded between 0 and 100:
$$\text{Score} = \min\left(100, \sum w_i\right)$$

- **LOW Risk (0 to 29):** Standard routine transaction; no alert generated.
- **MEDIUM Risk (30 to 59):** Triggers a `MEDIUM` severity fraud alert for administrative review.
- **HIGH Risk (60 to 100):** Multiple rules triggered (e.g. High Amount + Abnormal Hours = 70); triggers a `HIGH` severity alert.

### 5.3 Account Risk Scoring Model
Sender bank accounts maintain a dynamic risk score (0 to 100) calculated over a 30-day historical window:
- Based on transaction frequency, flagged rule frequency, and high-value volume.
- Classified as `LOW` (0–29), `MEDIUM` (30–59), or `HIGH` (60–100).
- Remains independent of individual transaction determinations.

---

## 6. User and Administrator Workflows

### 6.1 Customer Workflow
1. **Registration:** Public registration form (`RegisterView.fxml`) validates inputs and atomically provisions an account with simulated ₹50,000.00 INR balance.
2. **Login:** Authenticates using BCrypt hash comparison; inactive/suspended accounts are rejected.
3. **Dashboard:** Displays balance, masked account number, transaction history table, account risk badge, and customer notifications.
4. **Money Transfer:** Executes simulated transfers to any valid account. Automatically computes risk score and updates balances.
5. **Customer Privacy:** Customers can see transaction risk scores but never see internal fraud rule IDs, calculation weights, or investigator notes.

### 6.2 Administrator Workflow
1. **Admin Login:** Dedicated administrative login (`admin.vikram@banksecurity.internal` / `senior.meera@banksecurity.internal`).
2. **Operations Dashboard:** View aggregate system metrics, active accounts, high-risk counts, and the unresolved fraud alert queue.
3. **Forensic Investigation:** Select any flagged transaction to load the forensic dossier:
   - Full transaction metadata, channel, and IST timestamp.
   - Dual risk view: Initial score/level vs current score/level.
   - Sender and recipient account profiles, balance, and account risk.
   - Historical transactions from the sender.
   - Append-only investigation notes log.
4. **Case Determination:** Record formal decision (`UNDER_INVESTIGATION`, `CONFIRMED_GENUINE`, `CONFIRMED_FRAUD`, `ESCALATED`) accompanied by a mandatory investigation note.
5. **Confirmed Genuine Invariant:** Selecting `CONFIRMED_GENUINE` resets the transaction's `current_risk_score` to 0 and `current_risk_level` to `LOW`. The `initial_risk_score` remains permanently preserved.

---

## 7. Admin-Only AI Assistant

- **Access:** Available exclusively inside the forensic investigation view to administrators.
- **Grounding:** Ingests live telemetry facts: transaction ID, amount, timestamp, channel, flagged rules, sender balance, counterparty account, and account risk score.
- **Behavior:**
  - With `AI_API_KEY`: Generates natural-language forensic intelligence via Google Gemini API.
  - Without `AI_API_KEY`: Emits a structured grounded advisory fallback highlighting exact risk factors and noting API key status.
- **Guardrails:** Operates strictly in a read-only advisory capacity; cannot modify database records, approve transfers, or bypass RBAC rules.

---

## 8. Setup & Execution Instructions (Windows)

### Prerequisites
- Java Development Kit (JDK) 17 (Java 17 64-bit)
- Apache Maven 3.8+
- MySQL Server 8.0+ running on port 3306

### Environment Variables (PowerShell)
Configure connection credentials in your terminal session before launching:
```powershell
$env:MYSQL_HOST = "localhost"
$env:MYSQL_PORT = "3306"
$env:MYSQL_DATABASE = "transaction_fraud_db"
$env:MYSQL_USERNAME = "fraud_app_user"
$env:MYSQL_PASSWORD = "<your-mysql-password>"

# Optional: Google Gemini AI API Key
$env:AI_API_KEY = "<your-gemini-api-key>"
```

### Launching the Desktop Application
**Option A: Via Direct Java Classpath (Recommended)**
```powershell
java -cp "target/classes;target/dependency/*" com.frauddetection.ui.Launcher
```

**Option B: Via Maven JavaFX Plugin**
```powershell
mvn javafx:run
```

### 8.4 Demo Credentials & Account Provisioning

> [!WARNING]
> **Pre-Seeded Data Password Hash Notice:**  
> The demonstration records in `seed_data_mysql.sql` contain synthetic placeholder BCrypt hashes (`$2a$12$K8yY.0.4rZ...`) that do not mathematically match plaintext `Password123!`. Attempting to log into those pre-seeded accounts directly with `Password123!` will correctly fail authentication. To ensure authentic end-to-end demonstrations without weakening database security, use the procedures below:

1. **Customer Demonstration (Recommended Path):**
   - Click **"New customer? Open an account"** on the login screen.
   - Register a live customer profile (e.g. `demo.user@example.com` / `Password123!`).
   - The application computes an authentic BCrypt cost-12 hash in real time, atomically provisions a bank account with **₹50,000.00 INR**, and logs in immediately.

2. **Administrator Demonstration (DBA Setup Path):**
   - Because the application account (`fraud_app_user`) intentionally lacks `INSERT` and `UPDATE` grants on `profiles.role` (least privilege), administrator accounts must be provisioned or updated directly via MySQL root / DBA.
   - To activate the seed administrator account `admin.vikram@banksecurity.internal` for `Password123!`, execute this one-time update in MySQL as root/DBA:
     ```sql
     UPDATE transaction_fraud_db.profiles 
     SET password_hash = '$2a$12$fgfOO8.t19OytQxc1kRh1e5nPnd8qZJkee4UwN2WYmsiEI7Fcvbbe' 
     WHERE email = 'admin.vikram@banksecurity.internal';
     ```
   - Alternatively, to provision a new administrator via DBA:
     ```sql
     INSERT INTO transaction_fraud_db.profiles (id, email, password_hash, full_name, role, status)
     VALUES (UUID(), 'lead.admin@banksecurity.internal', 
             '$2a$12$fgfOO8.t19OytQxc1kRh1e5nPnd8qZJkee4UwN2WYmsiEI7Fcvbbe', 
             'Lead Security Admin', 'ADMIN', 'ACTIVE');
     ```

---

## 9. Verification & Test Summary

All test suites execute without failure:

| Test Suite | Purpose | Tests | Status |
| :--- | :--- | :---: | :---: |
| **Stage 4 Backend** | BCrypt, validation, RBAC, customer isolation, atomic rollback | 80 | **80 / 80 PASSED** |
| **Stage 5 UI** | FXML parsing, headless JavaFX toolkit, styles, demo credentials | 25 | **25 / 25 PASSED** |
| **Stage 6 Fraud Engine** | High amount, abnormal hours, velocity burst, atomic transfer | 146 | **146 / 146 PASSED** |
| **Stage 7 Investigation** | Decisions, notes, genuine score reset, AI assistant grounding | 86 | **86 / 86 PASSED** |
| **Stage 8 Live Integration** | Live MySQL 8.0 connectivity, schema, triggers, E2E workflow | 65 | **65 / 65 PASSED** |
| **Total Test Suite** | Consolidated end-to-end verification | **402** | **100% SUCCESS** |

