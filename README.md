# BankGuard AI — AI-Powered Transaction Fraud Detection and Intelligent Investigation System

> [!NOTE]
> **Project Classification:** Demonstration-Ready Academic & Educational Simulation.  
> BankGuard AI is an educational prototype and proof-of-concept designed to demonstrate real-time transaction risk scoring, multi-rule fraud detection heuristics, and forensic investigation workflows. All balances, accounts, and transfers operate on simulated Indian Rupee (INR) ledgers and are **not intended for real-world financial operations or production banking rails**.

BankGuard AI is built with **Java 17 LTS**, **JavaFX 17**, **MySQL 8.0**, **HikariCP**, and **Google Gemini AI**.

---

## Quick Start (Windows)

### 1. Configure Environment Variables (PowerShell)
```powershell
$env:MYSQL_HOST = "localhost"
$env:MYSQL_PORT = "3306"
$env:MYSQL_DATABASE = "transaction_fraud_db"
$env:MYSQL_USERNAME = "fraud_app_user"
$env:MYSQL_PASSWORD = "<your-mysql-password>"

# Optional: Google Gemini API Key for Live AI Assistant
$env:AI_API_KEY = "<your-gemini-api-key>"
```

### 2. Launch Application
**Option A: Direct Classpath Execution (Fastest)**
```powershell
java -cp "target/classes;target/dependency/*" com.frauddetection.ui.Launcher
```

**Option B: Maven JavaFX Plugin**
```powershell
mvn javafx:run
```

---

## Demonstration Credentials & Provisioning

> [!IMPORTANT]
> **Pre-Seeded Data Password Hash Notice:**  
> The static demonstration records in `seed_data_mysql.sql` contain synthetic placeholder BCrypt hashes (`$2a$12$K8yY.0.4rZ...`) that do not match plaintext `Password123!`. This prevents accidental credential collisions.

- **Customer Demonstration (Recommended):** Click **"New customer? Open an account"** on the login screen to register a live working customer account (e.g. `rahul.sharma@example.com` / `Password123!`). The registration service generates an authentic BCrypt hash in real time and atomically provisions a simulated account with **₹50,000.00 INR**.
- **Administrator Demonstration:** To log in as the pre-seeded lead investigator `admin.vikram@banksecurity.internal` using `Password123!`, execute this one-time DBA update in MySQL as root/DBA:
  ```sql
  UPDATE transaction_fraud_db.profiles 
  SET password_hash = '$2a$12$fgfOO8.t19OytQxc1kRh1e5nPnd8qZJkee4UwN2WYmsiEI7Fcvbbe' 
  WHERE email = 'admin.vikram@banksecurity.internal';
  ```

| Persona | Email | Password | Role | Provisioning Method |
| :--- | :--- | :--- | :---: | :--- |
| **Lead Investigator** | `admin.vikram@banksecurity.internal` | `Password123!` | `ADMIN` | Activate via DBA SQL command above |
| **New Customer** | `rahul.sharma@example.com` | `Password123!` | `USER` | Register live via "Open an account" UI |

---

## Test Suites & Build Verification

Compile and run all offline unit and service verification suites:
```powershell
mvn clean compile
mvn dependency:copy-dependencies -DoutputDirectory=target/dependency

# Run Stage 4 Backend Tests (80 tests)
java -cp "target/classes;target/dependency/*" com.frauddetection.test.Stage4BackendTest

# Run Stage 5 UI Tests (25 tests)
java -cp "target/classes;target/dependency/*" com.frauddetection.test.Stage5UITest

# Run Stage 6 Fraud Engine Tests (146 tests)
java -cp "target/classes;target/dependency/*" com.frauddetection.test.Stage6FraudEngineTest

# Run Stage 7 Investigation Tests (86 tests)
java -cp "target/classes;target/dependency/*" com.frauddetection.test.Stage7InvestigationTest

# Run Stage 8 Live Integration Tests (Requires MySQL connection)
java -cp "target/classes;target/dependency/*" com.frauddetection.test.Stage8LiveIntegrationTest
```

---

## Documentation

Detailed architectural and demonstration documentation is available in the [`docs/`](docs/) directory:
- [**Project Documentation**](docs/PROJECT_DOCUMENTATION.md): Complete architecture, schema, rules, security model, and API reference.
- [**Demonstration Guide**](docs/DEMONSTRATION_GUIDE.md): Step-by-step sequence for presenting the application to evaluators.

