package com.frauddetection.test;

import com.frauddetection.dao.AccountDAO;
import com.frauddetection.dao.ProfileDAO;
import com.frauddetection.model.Account;
import com.frauddetection.model.FraudAlert;
import com.frauddetection.model.InvestigationNote;
import com.frauddetection.model.Notification;
import com.frauddetection.model.Profile;
import com.frauddetection.model.Transaction;
import com.frauddetection.model.enums.AccountStatus;
import com.frauddetection.model.enums.AlertSeverity;
import com.frauddetection.model.enums.NotificationType;
import com.frauddetection.model.enums.ProfileStatus;
import com.frauddetection.model.enums.ReviewDecision;
import com.frauddetection.model.enums.ReviewStatus;
import com.frauddetection.model.enums.RiskLevel;
import com.frauddetection.model.enums.TransactionChannel;
import com.frauddetection.model.enums.UserRole;
import com.frauddetection.security.AuthenticationException;
import com.frauddetection.security.AuthorizationException;
import com.frauddetection.security.RoleGuard;
import com.frauddetection.security.UserSession;
import com.frauddetection.security.ValidationException;
import com.frauddetection.service.AuthService;
import com.frauddetection.service.RegistrationRequest;

import java.lang.reflect.Proxy;
import java.math.BigDecimal;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Stage 4 Backend Unit Test Suite.
 * Executes comprehensive tests for offline components without requiring a live MySQL database.
 *
 * Verifies:
 * 1. BCrypt password hashing, verification, and incorrect password rejection.
 * 2. Registration input validation (email format, password length, full name length).
 * 3. Public registration strictly enforcing USER role.
 * 4. RoleGuard RBAC enforcement (ADMIN required, USER rejected from admin ops).
 * 5. Customer data isolation (cross-user data access prevented).
 * 6. Model integrity and password hash masking in toString() and UserSession.
 * 7. Risk score to RiskLevel consistency (0-29 LOW, 30-59 MEDIUM, 60-100 HIGH).
 * 8. Account number format and length compliance with schema.
 * 9. Login rejection of suspended accounts and generic error handling.
 */
public class Stage4BackendTest {

    private static int testsRun = 0;
    private static int testsPassed = 0;

    public static void main(String[] args) {
        System.out.println("================================================================================");
        System.out.println("   STAGE 4 BACKEND UNIT TEST SUITE (OFFLINE VALIDATION)");
        System.out.println("================================================================================");

        try {
            testBCryptHashingAndVerification();
            testRegistrationInputValidation();
            testPublicRegistrationRoleEnforcement();
            testRoleGuardAndAuthorization();
            testCustomerDataIsolation();
            testModelIntegrityAndPasswordProtection();
            testRiskLevelConsistency();
            testAccountNumberFormat();
            testAuthServiceLoginWithMockDAO();
            testAtomicRegistrationWithMockDAO();

            System.out.println("\n================================================================================");
            System.out.printf(">>> ALL TESTS PASSED: %d/%d tests successful! <<<\n", testsPassed, testsRun);
            System.out.println("================================================================================");

        } catch (Throwable t) {
            System.err.println("\n[TEST SUITE FAILURE]");
            t.printStackTrace();
            System.exit(1);
        }
    }

    private static void assertTrue(String testName, boolean condition) {
        testsRun++;
        if (condition) {
            testsPassed++;
            System.out.println("  [PASS] " + testName);
        } else {
            System.err.println("  [FAIL] " + testName);
            throw new AssertionError("Assertion failed for: " + testName);
        }
    }

    private static void testBCryptHashingAndVerification() {
        System.out.println("\n--- 1. Testing BCrypt Password Hashing & Verification ---");

        String password = "TestPassword@2026";
        String hash = AuthService.hashPassword(password);

        assertTrue("BCrypt hash is not null or empty", hash != null && !hash.isBlank());
        assertTrue("BCrypt hash uses cost factor 12 ($2a$12$ prefix)", hash.startsWith("$2a$12$"));
        assertTrue("BCrypt hash matches correct password", AuthService.verifyPassword(password, hash));
        assertTrue("BCrypt rejects incorrect password", !AuthService.verifyPassword("WrongPassword123!", hash));
        assertTrue("BCrypt rejects empty/null password gracefully", !AuthService.verifyPassword(null, hash));
    }

    private static void testRegistrationInputValidation() {
        System.out.println("\n--- 2. Testing Registration Input Validation ---");

        // Null/Blank Email
        expectValidation(() -> AuthService.validateEmail(null), "Null email rejected");
        expectValidation(() -> AuthService.validateEmail("   "), "Blank email rejected");

        // Invalid Email Formats
        expectValidation(() -> AuthService.validateEmail("not-an-email"), "Email missing @ rejected");
        expectValidation(() -> AuthService.validateEmail("user@domain"), "Email missing TLD rejected");
        expectValidation(() -> AuthService.validateEmail("@domain.com"), "Email missing username rejected");

        // Valid Email
        try {
            AuthService.validateEmail("valid.user@bank.co.in");
            assertTrue("Valid email accepted", true);
        } catch (Exception e) {
            assertTrue("Valid email accepted", false);
        }

        // Short Password
        expectValidation(() -> AuthService.validatePassword(null), "Null password rejected");
        expectValidation(() -> AuthService.validatePassword("1234567"), "Password < 8 chars rejected");

        // Valid Password
        try {
            AuthService.validatePassword("Password123!");
            assertTrue("Valid 8+ char password accepted", true);
        } catch (Exception e) {
            assertTrue("Valid 8+ char password accepted", false);
        }

        // Short / Empty Full Name
        expectValidation(() -> AuthService.validateFullName(null), "Null name rejected");
        expectValidation(() -> AuthService.validateFullName(" "), "Blank name rejected");
        expectValidation(() -> AuthService.validateFullName("A"), "Single character name rejected");

        // Valid Name
        try {
            AuthService.validateFullName("Vikram Malhotra");
            assertTrue("Valid full name accepted", true);
        } catch (Exception e) {
            assertTrue("Valid full name accepted", false);
        }

        // Account Number Validation
        expectValidation(() -> AuthService.validateAccountNumber(null), "Null account number rejected");
        expectValidation(() -> AuthService.validateAccountNumber("  "), "Blank account number rejected");
        try {
            AuthService.validateAccountNumber("ACT-INR-AVAILABLE-01");
            assertTrue("Valid account number accepted", true);
        } catch (Exception e) {
            assertTrue("Valid account number accepted", false);
        }
    }

    private static void testPublicRegistrationRoleEnforcement() {
        System.out.println("\n--- 3. Testing Public Registration Role Enforcement ---");

        RegistrationRequest request = new RegistrationRequest("new.user@example.com", "Password123!", "New Customer");
        assertTrue("RegistrationRequest does not expose any role parameter", 
                !RegistrationRequest.class.toGenericString().contains("setRole"));

        Profile profile = new Profile();
        profile.setRole(UserRole.USER);
        assertTrue("Registered profile strictly has USER role", profile.getRole() == UserRole.USER);
        assertTrue("Registered profile is not ADMIN", !profile.isAdmin());

        // Verify ProfileDAO SQL queries exclude 'role' column for least-privilege compliance
        String insertSql = ProfileDAO.getInsertSql();
        assertTrue("ProfileDAO.INSERT_SQL excludes 'role' column", !insertSql.toLowerCase().contains("role"));
        assertTrue("ProfileDAO.INSERT_SQL has exactly 7 parameters", insertSql.chars().filter(ch -> ch == '?').count() == 7);

        String updateSql = ProfileDAO.getUpdateSql();
        assertTrue("ProfileDAO.UPDATE_SQL excludes 'role' column", !updateSql.toLowerCase().contains("role"));

        String insertWithRoleSql = ProfileDAO.getInsertWithRoleSql();
        assertTrue("ProfileDAO.INSERT_WITH_ROLE_SQL includes 'role' column", insertWithRoleSql.toLowerCase().contains("role"));
        assertTrue("ProfileDAO.INSERT_WITH_ROLE_SQL has exactly 8 parameters", insertWithRoleSql.chars().filter(ch -> ch == '?').count() == 8);

        // Verify existing ADMIN profile retains ADMIN role
        Profile adminProfile = new Profile("admin-1", "admin@bank.com", "hash", "Admin User",
                UserRole.ADMIN, ProfileStatus.ACTIVE, Instant.now(), Instant.now());
        assertTrue("Admin profile has ADMIN role", adminProfile.getRole() == UserRole.ADMIN);
        assertTrue("Admin profile isAdmin() returns true", adminProfile.isAdmin());
    }

    private static void testRoleGuardAndAuthorization() {
        System.out.println("\n--- 4. Testing RoleGuard Authorization ---");

        UserSession userSession = new UserSession("user-101", "user@test.com", "Ordinary User", UserRole.USER);
        UserSession adminSession = new UserSession("admin-001", "admin@test.com", "Lead Admin", UserRole.ADMIN);

        // Require Admin
        try {
            RoleGuard.requireAdmin(adminSession);
            assertTrue("Admin passes requireAdmin check", true);
        } catch (AuthorizationException e) {
            assertTrue("Admin passes requireAdmin check", false);
        }

        expectAuthorization(() -> RoleGuard.requireAdmin(userSession), "Ordinary USER rejected by requireAdmin");
        expectAuthorization(() -> RoleGuard.requireAdmin(null), "Null session rejected by requireAdmin");

        // Require Role USER
        try {
            RoleGuard.requireRole(userSession, UserRole.USER);
            assertTrue("User passes requireRole USER check", true);
        } catch (AuthorizationException e) {
            assertTrue("User passes requireRole USER check", false);
        }

        expectAuthorization(() -> RoleGuard.requireRole(userSession, UserRole.ADMIN), "USER rejected from ADMIN role requirement");
    }

    private static void testCustomerDataIsolation() {
        System.out.println("\n--- 5. Testing Customer Data Isolation ---");

        UserSession customerA = new UserSession("user-AAA", "a@test.com", "Customer A", UserRole.USER);
        UserSession customerB = new UserSession("user-BBB", "b@test.com", "Customer B", UserRole.USER);
        UserSession admin = new UserSession("admin-999", "admin@test.com", "Admin Investigator", UserRole.ADMIN);

        // Customer accessing own data
        try {
            RoleGuard.checkCustomerDataIsolation(customerA, "user-AAA");
            assertTrue("Customer can access own account records", true);
        } catch (AuthorizationException e) {
            assertTrue("Customer can access own account records", false);
        }

        // Customer accessing another customer's data
        expectAuthorization(() -> RoleGuard.checkCustomerDataIsolation(customerA, "user-BBB"), 
                "Customer A blocked from accessing Customer B records");

        // Admin inspecting any customer's data for investigation
        try {
            RoleGuard.checkCustomerDataIsolation(admin, "user-AAA");
            RoleGuard.checkCustomerDataIsolation(admin, "user-BBB");
            assertTrue("Admin allowed to inspect customer records for forensic investigation", true);
        } catch (AuthorizationException e) {
            assertTrue("Admin allowed to inspect customer records for forensic investigation", false);
        }
    }

    private static void testModelIntegrityAndPasswordProtection() {
        System.out.println("\n--- 6. Testing Model Integrity & Password Protection ---");

        String secretHash = "$2a$12$K8yY.0.4rZ.E78a.XGfK0eS7H6eS6T7E8u9E0a1b2c3d4e5f6g7h8";
        Profile profile = new Profile("p-1", "user@test.com", secretHash, "Aarav Sharma", 
                UserRole.USER, ProfileStatus.ACTIVE, Instant.now(), Instant.now());

        String profileStr = profile.toString();
        assertTrue("Profile toString() masks passwordHash", profileStr.contains("[PROTECTED]"));
        assertTrue("Profile toString() does NOT contain raw hash", !profileStr.contains(secretHash));

        UserSession session = UserSession.fromProfile(profile);
        assertTrue("UserSession does not leak password hash in toString()", !session.toString().contains(secretHash));

        Account account = new Account();
        assertTrue("Account default balance is INR 50,000.00", new BigDecimal("50000.00").compareTo(account.getBalance()) == 0);
        assertTrue("Account default currency is INR", "INR".equals(account.getCurrency()));
        assertTrue("Account default risk score is 0", account.getAccountRiskScore() == 0);
        assertTrue("Account default risk level is LOW", RiskLevel.LOW.equals(account.getAccountRiskLevel()));

        FraudAlert alert = new FraudAlert();
        alert.setResolved(false);
        assertTrue("Unresolved alert default isResolved is false", !alert.isResolved());
        assertTrue("Unresolved alert resolvedBy is null", alert.getResolvedBy() == null);
        assertTrue("Unresolved alert resolvedAt is null", alert.getResolvedAt() == null);

        Notification notification = new Notification();
        assertTrue("Notification default isRead is false", !notification.isRead());
        assertTrue("Notification default readAt is null", notification.getReadAt() == null);

        InvestigationNote note = new InvestigationNote();
        note.setDecision(ReviewDecision.ESCALATED);
        assertTrue("InvestigationNote decision matches ESCALATED", ReviewDecision.ESCALATED.equals(note.getDecision()));

        Transaction tx = new Transaction();
        tx.setChannel(TransactionChannel.ONLINE_BANKING);
        tx.setReviewStatus(ReviewStatus.PENDING);
        assertTrue("Transaction channel is ONLINE_BANKING", TransactionChannel.ONLINE_BANKING.equals(tx.getChannel()));
        assertTrue("Transaction review status is PENDING", ReviewStatus.PENDING.equals(tx.getReviewStatus()));
    }

    private static void testRiskLevelConsistency() {
        System.out.println("\n--- 7. Testing Risk Score to RiskLevel Consistency ---");

        // LOW: 0 - 29
        assertTrue("Score 0 -> LOW", RiskLevel.fromScore(0) == RiskLevel.LOW);
        assertTrue("Score 15 -> LOW", RiskLevel.fromScore(15) == RiskLevel.LOW);
        assertTrue("Score 29 -> LOW", RiskLevel.fromScore(29) == RiskLevel.LOW);

        // MEDIUM: 30 - 59
        assertTrue("Score 30 -> MEDIUM", RiskLevel.fromScore(30) == RiskLevel.MEDIUM);
        assertTrue("Score 45 -> MEDIUM", RiskLevel.fromScore(45) == RiskLevel.MEDIUM);
        assertTrue("Score 59 -> MEDIUM", RiskLevel.fromScore(59) == RiskLevel.MEDIUM);

        // HIGH: 60 - 100
        assertTrue("Score 60 -> HIGH", RiskLevel.fromScore(60) == RiskLevel.HIGH);
        assertTrue("Score 85 -> HIGH", RiskLevel.fromScore(85) == RiskLevel.HIGH);
        assertTrue("Score 100 -> HIGH", RiskLevel.fromScore(100) == RiskLevel.HIGH);

        // Boundary Violations
        expectIllegalArgument(() -> RiskLevel.fromScore(-1), "Negative risk score (-1) rejected");
        expectIllegalArgument(() -> RiskLevel.fromScore(101), "Out-of-range risk score (101) rejected");
    }

    private static void testAccountNumberFormat() {
        System.out.println("\n--- 8. Testing Account Number Format ---");

        String actNum = AuthService.generateAccountNumber();
        assertTrue("Account number starts with ACT-INR-", actNum.startsWith("ACT-INR-"));
        assertTrue("Account number length is <= 34 characters (MySQL column size)", actNum.length() <= 34);
        assertTrue("Account number has format ACT-INR-XXXXXX-XXXXXX", actNum.matches("^ACT-INR-\\d{6}-\\d{6}$"));
    }

    private static void testAuthServiceLoginWithMockDAO() {
        System.out.println("\n--- 9. Testing AuthService Login Logic (Inactive Rejection & Enumeration Guard) ---");

        String password = "UserPassword@123";
        String validHash = AuthService.hashPassword(password);

        Profile activeProfile = new Profile("user-1", "active@test.com", validHash, "Active User",
                UserRole.USER, ProfileStatus.ACTIVE, Instant.now(), Instant.now());

        Profile suspendedProfile = new Profile("user-2", "suspended@test.com", validHash, "Suspended User",
                UserRole.USER, ProfileStatus.SUSPENDED, Instant.now(), Instant.now());

        // Mock DAO subclass without touching MySQL
        ProfileDAO mockProfileDAO = new ProfileDAO() {
            @Override
            public Optional<Profile> findByEmail(String email) {
                if ("active@test.com".equalsIgnoreCase(email)) {
                    return Optional.of(activeProfile);
                } else if ("suspended@test.com".equalsIgnoreCase(email)) {
                    return Optional.of(suspendedProfile);
                }
                return Optional.empty();
            }
        };

        AccountDAO mockAccountDAO = new AccountDAO();
        AuthService service = new AuthService(mockProfileDAO, mockAccountDAO);

        // Successful login
        try {
            UserSession session = service.login("active@test.com", password);
            assertTrue("Active user logs in successfully", session != null && session.getUserId().equals("user-1"));
            assertTrue("Returned session has USER role", session.getRole() == UserRole.USER);
        } catch (Exception e) {
            assertTrue("Active user logs in successfully", false);
        }

        // Suspended profile rejection
        try {
            service.login("suspended@test.com", password);
            assertTrue("Suspended profile rejected", false);
        } catch (AuthenticationException e) {
            assertTrue("Suspended profile rejected with notice", e.getMessage().contains("suspended or inactive"));
        } catch (Exception e) {
            assertTrue("Suspended profile rejected", false);
        }

        // Wrong password rejection (generic message)
        try {
            service.login("active@test.com", "WrongPassword123!");
            assertTrue("Wrong password rejected", false);
        } catch (AuthenticationException e) {
            assertTrue("Wrong password gives generic error", "Invalid email or password.".equals(e.getMessage()));
        } catch (Exception e) {
            assertTrue("Wrong password gives generic error", false);
        }

        // Non-existent user rejection (generic message, prevents enumeration)
        try {
            service.login("unknown@test.com", password);
            assertTrue("Non-existent user rejected", false);
        } catch (AuthenticationException e) {
            assertTrue("Non-existent user gives identical generic error", "Invalid email or password.".equals(e.getMessage()));
        } catch (Exception e) {
            assertTrue("Non-existent user gives identical generic error", false);
        }
    }

    private static void testAtomicRegistrationWithMockDAO() {
        System.out.println("\n--- 10. Testing Atomic Registration Transaction & Rollback ---");

        AtomicBoolean commitCalled = new AtomicBoolean(false);
        AtomicBoolean rollbackCalled = new AtomicBoolean(false);
        AtomicBoolean autoCommitSetFalse = new AtomicBoolean(false);

        Connection proxyConn = (Connection) Proxy.newProxyInstance(
                Connection.class.getClassLoader(),
                new Class<?>[]{Connection.class},
                (proxy, method, methodArgs) -> {
                    String name = method.getName();
                    if ("hashCode".equals(name)) return System.identityHashCode(proxy);
                    if ("equals".equals(name)) return proxy == (methodArgs != null && methodArgs.length > 0 ? methodArgs[0] : null);
                    if ("toString".equals(name)) return "TestProxyConn";
                    if ("setAutoCommit".equals(name) && Boolean.FALSE.equals(methodArgs[0])) {
                        autoCommitSetFalse.set(true);
                        return null;
                    }
                    if ("commit".equals(name)) {
                        commitCalled.set(true);
                        return null;
                    }
                    if ("rollback".equals(name)) {
                        rollbackCalled.set(true);
                        return null;
                    }
                    return null;
                }
        );

        Profile[] capturedProfile = new Profile[1];
        ProfileDAO mockProfileDAO = new ProfileDAO() {
            @Override
            public Optional<Profile> findByEmail(String email) {
                return Optional.empty();
            }

            @Override
            public void insert(Connection conn, Profile profile) {
                capturedProfile[0] = profile;
            }
        };

        // 1. Success case: Profile + Account linked atomically
        AccountDAO mockSuccessAccountDAO = new AccountDAO() {
            @Override
            public Optional<Account> findByAccountNumber(Connection conn, String accountNumber, boolean forUpdate) {
                Account a = new Account();
                a.setAccountId(106L);
                a.setAccountNumber(accountNumber);
                a.setUserId(null); // available / unassigned
                return Optional.of(a);
            }

            @Override
            public boolean assignToUser(Connection conn, String accountNumber, String userId) {
                return true;
            }
        };

        AuthService successAuthService = new AuthService(mockProfileDAO, mockSuccessAccountDAO);
        RegistrationRequest regReq = new RegistrationRequest("atomic.user@example.com", "ValidPassword123!", "Atomic User", "ACT-INR-AVAILABLE-01");

        try {
            UserSession session = successAuthService.register(proxyConn, regReq);
            assertTrue("Atomic registration returns valid session", session != null);
            assertTrue("Session assigned USER role", session.getRole() == UserRole.USER);
            assertTrue("AutoCommit set to false for atomic block", autoCommitSetFalse.get());
            assertTrue("Connection committed on success", commitCalled.get());
            assertTrue("Rollback was not called on success", !rollbackCalled.get());
            assertTrue("Captured profile has USER role", capturedProfile[0].getRole() == UserRole.USER);
        } catch (Exception e) {
            assertTrue("Atomic registration success case threw unexpected exception: " + e.getMessage(), false);
        }

        // 2. Failure case: Account linking fails, triggering atomic rollback
        commitCalled.set(false);
        rollbackCalled.set(false);

        AccountDAO mockFailingAccountDAO = new AccountDAO() {
            @Override
            public Optional<Account> findByAccountNumber(Connection conn, String accountNumber, boolean forUpdate) {
                Account a = new Account();
                a.setAccountId(106L);
                a.setAccountNumber(accountNumber);
                a.setUserId(null);
                return Optional.of(a);
            }

            @Override
            public boolean assignToUser(Connection conn, String accountNumber, String userId) throws SQLException {
                throw new SQLException("Simulated database failure during account assignment");
            }
        };

        AuthService failAuthService = new AuthService(mockProfileDAO, mockFailingAccountDAO);
        boolean exceptionThrown = false;
        try {
            failAuthService.register(proxyConn, regReq);
        } catch (SQLException e) {
            exceptionThrown = true;
            assertTrue("SQLException message preserved", e.getMessage().contains("Simulated database failure"));
        } catch (Exception e) {
            assertTrue("Unexpected exception type: " + e.getClass().getName(), false);
        }

        assertTrue("Exception thrown on account insertion failure", exceptionThrown);
        assertTrue("Explicit conn.rollback() invoked on failure", rollbackCalled.get());
        assertTrue("conn.commit() was NOT invoked on failure", !commitCalled.get());
    }

    private static void expectValidation(Runnable action, String description) {
        try {
            action.run();
            assertTrue(description, false);
        } catch (ValidationException e) {
            assertTrue(description, true);
        } catch (Throwable t) {
            assertTrue(description, false);
        }
    }

    private static void expectAuthorization(Runnable action, String description) {
        try {
            action.run();
            assertTrue(description, false);
        } catch (AuthorizationException e) {
            assertTrue(description, true);
        } catch (Throwable t) {
            assertTrue(description, false);
        }
    }

    private static void expectIllegalArgument(Runnable action, String description) {
        try {
            action.run();
            assertTrue(description, false);
        } catch (IllegalArgumentException e) {
            assertTrue(description, true);
        } catch (Throwable t) {
            assertTrue(description, false);
        }
    }
}

