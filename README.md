
# BankGuard AI – AI-Powered Transaction Fraud Detection and Intelligent Investigation System

## Project Overview

BankGuard AI is a Java-based banking application designed to detect potentially fraudulent financial transactions and help administrators investigate suspicious activities.

In digital banking, customers perform transactions regularly through online platforms. However, unauthorized transactions and unusual financial activities can lead to financial losses. Detecting such activities at an early stage is important for improving banking security.

BankGuard AI addresses this problem by combining transaction processing, rule-based fraud detection, risk classification, secure authentication, and AI-powered investigation assistance in one application.

The system automatically evaluates transactions, calculates a risk score, classifies them into LOW, MEDIUM, or HIGH risk levels, and generates alerts for suspicious transactions. Administrators can review these alerts and record investigation decisions.

---

## Project Objectives

- Provide secure customer registration and login.
- Allow customers to manage their banking accounts.
- Support secure money transfers between accounts.
- Automatically evaluate transactions for suspicious activity.
- Calculate risk scores and classify transactions.
- Generate fraud alerts for administrators.
- Provide an admin dashboard for monitoring and investigation.
- Integrate AI assistance to support investigation activities.
- Maintain transaction records and investigation history.

---

## Key Features

### 1. Secure User Authentication
- Customer registration and login.
- Password hashing using BCrypt.
- Session management.
- Role-based access control for customers and administrators.
- Input validation and authentication error handling.

### 2. Account Management
- Customer account information.
- Account balance management.
- Account status validation.
- Secure account-related operations.

### 3. Transaction Processing
- Money transfers between accounts.
- Sender and receiver account validation.
- Balance verification before processing.
- Transaction record storage.
- Database transaction handling to maintain consistency.

### 4. Intelligent Fraud Detection

The application evaluates transactions using predefined fraud detection rules.

It considers factors such as:
- Transaction amount.
- Transaction time.
- Frequency of recent transactions.

Based on these factors, the system calculates a risk score and assigns a risk level.

### 5. Fraud Alerts
- Suspicious transactions generate alerts.
- Administrators can view fraud alerts.
- Alerts help identify transactions that require further investigation.

### 6. Admin Investigation
- Admin dashboard for monitoring transactions.
- Review suspicious activities.
- Investigate flagged transactions.
- Record investigation notes and review decisions.
- Maintain investigation history.

### 7. AI-Powered Assistance
- Gemini API integration.
- AI assistant for investigation-related support.
- Chat history storage.
- Helps administrators understand suspicious transaction information.

---

## How the System Works

The application follows a sequence of operations from user authentication to transaction monitoring and investigation.

```text
          START
            |
            v
      User Registration
        / Login
            |
            v
     Authentication Check
            |
            v
      User Dashboard
            |
            v
    Initiate Money Transfer
            |
            v
    Validate Transaction
            |
            v
    Process Transaction
            |
            v
    Fraud Detection Engine
            |
            v
      Calculate Risk Score
            |
            v
     Classify Risk Level
       /      |       \
      /       |        \
    LOW     MEDIUM     HIGH
     |         |         |
     v         v         v
  Normal    Generate   Generate
Transaction   Alert      Alert
               |          |
               v          v
             Admin Investigation
                    |
                    v
             Review Decision
                    |
                    v
                   END
```

### Step-by-Step Workflow

**Step 1 – User Authentication**

The customer registers or logs into the application. The system validates credentials and provides access according to the user's role.

**Step 2 – Transaction Initiation**

The customer enters the receiver's account details and the amount to transfer.

**Step 3 – Transaction Validation**

The backend validates account details, account status, available balance, and transaction information.

**Step 4 – Transaction Processing**

The transaction processing service handles the money transfer and maintains database consistency.

**Step 5 – Fraud Detection**

The Fraud Rule Engine evaluates the transaction using predefined rules and calculates a risk score.

**Step 6 – Risk Classification**

The calculated score is classified into one of three risk levels:

| Risk Score | Risk Level |
|---|---|
| 0–29 | LOW |
| 30–59 | MEDIUM |
| 60–100 | HIGH |

**Step 7 – Alert Generation**

Transactions meeting the alert threshold are flagged and made available for administrator review.

**Step 8 – Admin Investigation**

The administrator reviews suspicious transactions, adds investigation notes, and records a review decision.

**Step 9 – AI Assistance**

The integrated AI assistant can provide additional investigation-related support using the Gemini API.

---

## Fraud Detection Logic

BankGuard AI uses a rule-based risk scoring mechanism to identify potentially suspicious transactions.

The following rules contribute to the risk score:

| Detection Rule | Risk Points |
|---|---:|
| Transaction amount ≥ ₹50,000 | +40 |
| Transaction between 11 PM and 5 AM | +30 |
| At least 3 previous sender transactions within 10 minutes | +35 |

**Risk Score Calculation:**

`Risk Score = Sum of applicable risk points`

The final score is capped at 100.

**Risk Classification:**
- LOW: 0–29
- MEDIUM: 30–59
- HIGH: 60–100

Transactions with a risk score of 30 or above generate an alert for administrator review.

*Note: These are predefined demonstration rules. A flagged transaction is not automatically confirmed as fraud. It is reviewed by an administrator.*

---

## System Architecture

The project follows a layered architecture to separate user interface, business logic, database operations, and external AI integration.

```text
          JavaFX User Interface
                   |
                   v
          UI Controllers
                   |
                   v
          Service Layer
          /     |      \
         /      |       \
 Authentication Fraud   Transaction
   Service     Engine    Service
         \      |       /
          \     |      /
                   |
                   v
              DAO Layer
                   |
                   v
             JDBC / HikariCP
                   |
                   v
                MySQL

       External AI Integration
                   |
                   v
              Gemini API
```

### Main Project Packages

| Package | Responsibility |
|---|---|
| `config` | Application and database configuration |
| `dao` | Database access operations |
| `model` | Application data models |
| `model.enums` | Enumerations for roles, statuses, and risk levels |
| `security` | Authentication-related security and access control |
| `service` | Business logic and transaction processing |
| `service.ai` | AI integration and chat functionality |
| `ui` | JavaFX application entry points and view management |
| `ui.controller` | User interface event handling |
| `test` | Testing and verification classes |

---

## Database Design

The application uses MySQL to store customer information, accounts, transactions, fraud alerts, and investigation details.

The main database tables are:

| Table Name | Purpose |
|---|---|
| `profiles` | Stores customer and administrator profile information |
| `accounts` | Stores account details and balances |
| `transactions` | Stores transaction records |
| `fraud_alerts` | Stores suspicious transaction alerts |
| `notifications` | Stores user notifications |
| `ai_chat_history` | Stores AI assistant conversation history |
| `investigation_notes` | Stores administrator investigation notes |

Database scripts are available in:

`src/main/resources/`

Important SQL files include:
- `mysql_schema.sql`
- `schema.sql`
- `seed_data_mysql.sql`
- `migration_v2_account_registration.sql`

---

## Technologies and Tools Used

BankGuard AI is developed using a combination of Java technologies, database tools, security libraries, and AI integration.

### 1. Frontend Development
- **JavaFX:** Used to develop the desktop application interface.
- **FXML:** Used to design application screens and layouts.
- **CSS:** Used to style the interface and improve its appearance.

### 2. Backend Development
- **Java:** Handles application logic, authentication, transaction processing, and fraud detection.
- **JDBC:** Connects the Java application with the MySQL database.
- **Maven:** Manages project dependencies and build configuration.

### 3. Database Management
- **MySQL:** Stores user profiles, account details, transactions, fraud alerts, and investigation records.
- **HikariCP:** Manages database connections efficiently through connection pooling.

### 4. Security and Data Processing
- **BCrypt:** Hashes user passwords securely.
- **Gson:** Converts JSON data for communication with external AI services.

### 5. Artificial Intelligence
- **Google Gemini API:** Provides AI-powered assistance for administrator investigation activities.

### 6. Development and Version Control
- **Git:** Tracks source code changes and manages project versions.
- **GitHub:** Hosts the project repository and supports collaborative development.

---

## Project Structure

```text
BankGuard-AI/
│
├── docs/
│   ├── DEMONSTRATION_GUIDE.md
│   └── PROJECT_DOCUMENTATION.md
│
├── src/
│   └── main/
│       ├── java/
│       │   └── com/frauddetection/
│       │       ├── config/
│       │       ├── dao/
│       │       ├── model/
│       │       ├── security/
│       │       ├── service/
│       │       ├── test/
│       │       └── ui/
│       │
│       ├── resources/
│       │   ├── css/
│       │   ├── fxml/
│       │   ├── migrations/
│       │   ├── mysql_schema.sql
│       │   ├── schema.sql
│       │   └── application.properties.example
│       │
│       └── webapp/
│
├── pom.xml
├── README.md
└── .gitignore
```

---

## Installation and Setup

Follow these steps to run BankGuard AI on your local machine.

### Prerequisites

Install the following:

- Java Development Kit (JDK)
- Apache Maven
- MySQL Server
- Git
- JavaFX-compatible development environment

### Step 1 – Clone the Repository

```bash
git clone https://github.com/sukanya040/BankGuard-AI.git
```

### Step 2 – Open the Project

Open the cloned `BankGuard-AI` folder in IntelliJ IDEA, Eclipse, or VS Code.

### Step 3 – Configure MySQL

1. Start your MySQL server.
2. Create the required database.
3. Execute the SQL schema script from `src/main/resources/mysql_schema.sql`.
4. Execute seed data scripts if you need sample records.

### Step 4 – Configure Application Properties

Copy the example configuration file:

`src/main/resources/application.properties.example`

Create a local file named:

`src/main/resources/application.properties`

Configure your database credentials and required API settings in this local file.

**Important:** Never upload real database passwords or API keys to GitHub. Keep your actual configuration file private.

### Step 5 – Build the Project

Open the terminal in the project directory and run:

```bash
mvn clean install
```

### Step 6 – Run the Application

Use the configured JavaFX Maven run command:

```bash
mvn javafx:run
```

If your Maven configuration uses a different JavaFX plugin setup, run the application through the configured launcher class.

---

## Testing

The project contains test and verification classes for different application modules.

Examples include:

- `DatabaseConnectionTest.java` – Database connectivity verification.
- `CustomerRegistrationVerificationTest.java` – Registration verification.
- `Stage4BackendTest.java` – Backend functionality testing.
- `Stage5UITest.java` – UI testing.
- `Stage6FraudEngineTest.java` – Fraud detection testing.
- `Stage7InvestigationTest.java` – Investigation functionality testing.
- `Stage8LiveIntegrationTest.java` – Integration testing.

These tests help verify the application's functionality and integration between different modules.

---

## Security Considerations

BankGuard AI includes several security-related mechanisms:

- BCrypt password hashing.
- Role-based authorization.
- User session management.
- Account and transaction validation.
- Database transaction handling.
- Separation of configuration and source code.
- Protected API credentials through local configuration.

The application is an academic demonstration project and is not certified for production banking use.

---

## Team Contributions

The project can be divided into the following functional areas:

| Team Member Role | Contribution |
|---|---|
| Frontend Development | JavaFX screens, FXML layouts, CSS styling, and UI navigation |
| Database Management | MySQL database design, tables, relationships, and SQL scripts |
| Backend Development | Transaction processing, account operations, and business logic |
| Security and Fraud Detection | Authentication, authorization, risk scoring, and fraud alerts |
| AI Integration and Testing | Gemini API integration, testing, documentation, and project validation |

---

## Future Enhancements

- Integration of machine learning-based fraud prediction.
- Real-time transaction monitoring.
- Advanced behavioral analysis.
- Email and SMS fraud notifications.
- Multi-factor authentication.
- Enhanced analytics and reporting dashboards.
- Improved fraud detection using historical transaction patterns.
- Deployment as a scalable cloud-based banking security platform.

---

## Disclaimer

BankGuard AI is an academic software project developed for educational and demonstration purposes. Its rule-based fraud detection mechanism is designed to demonstrate suspicious transaction identification and administrator investigation workflows. It should not be considered a production-ready banking security solution.

---

## Conclusion

BankGuard AI demonstrates how Java-based application development, database management, secure authentication, transaction processing, rule-based fraud detection, and AI integration can work together to improve financial transaction monitoring.

By automatically evaluating transactions and supporting administrator investigations, the system provides a structured approach to identifying and reviewing potentially suspicious banking activities.

**Project Name:** BankGuard AI  
**Category:** Java Application / Financial Security / Fraud Detection  
**Repository:** https://github.com/sukanya040/BankGuard-AI
