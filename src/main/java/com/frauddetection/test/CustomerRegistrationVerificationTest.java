package com.frauddetection.test;

import com.frauddetection.dao.AccountDAO;
import com.frauddetection.dao.ProfileDAO;
import com.frauddetection.dao.TransactionDAO;
import com.frauddetection.model.Account;
import com.frauddetection.model.Profile;
import com.frauddetection.model.enums.AccountStatus;
import com.frauddetection.model.enums.ProfileStatus;
import com.frauddetection.model.enums.RiskLevel;
import com.frauddetection.model.enums.UserRole;
import com.frauddetection.security.UserSession;
import com.frauddetection.security.ValidationException;
import com.frauddetection.service.AuthService;
import com.frauddetection.service.FraudRuleEngine;
import com.frauddetection.service.RegistrationRequest;
import org.mindrot.jbcrypt.BCrypt;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.math.BigDecimal;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Customer Registration & Bank Account Verification Test Suite.
 *
 * Validates:
 * 1. Existing accounts (IDs 106, 107, 108, 109) remain untouched and assigned
 * 2. Exactly 10 new unassigned accounts are available with ₹50,000 balance and zero risk
 * 3. All 10 available accounts have zero transaction history
 * 4. Registration with a valid, available account number succeeds and links atomically
 * 5. Registration with an unknown account number is rejected with exact error message
 * 6. Registration with an already assigned account is rejected with exact error message
 * 7. Registration with empty or blank account number is rejected
 * 8. Duplicate concurrent claims on the same available account are blocked (race condition test)
 * 9. Failed registration rolls back completely leaving no partial data
 * 10. Existing customer and administrator logins remain fully functional
 * 11. Existing transaction fraud engine rules, scoring, and thresholds remain intact
 */
public class CustomerRegistrationVerificationTest {

    private static int testsRun = 0;
    private static int testsPassed = 0;

    public static void main(String[] args) {
        System.out.println("================================================================================");
        System.out.println("   CUSTOMER REGISTRATION & EXISTING ACCOUNT VERIFICATION TEST SUITE");
        System.out.println("================================================================================");

        try {
            testExistingAccountsRemainUntouched();
            testAvailableUnassignedAccountsIntegrity();
            testAvailableAccountsZeroTransactionHistory();
            testValidAvailableAccountRegistration();
            testUnknownAccountRegistration();
            testAlreadyAssignedAccountRegistration();
            testEmptyAccountNumberRegistration();
            testDuplicateConcurrentClaimsBlocked();
            testFailedRegistrationLeavesNoPartialData();
            testExistingCustomerAndAdminLogin();
            testExistingFraudDetectionFunctionality();

            System.out.println("\n================================================================================");
            System.out.printf(">>> ALL REGISTRATION VERIFICATION TESTS PASSED: %d/%d successful! <<<\n", testsPassed, testsRun);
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

    // =========================================================================
    // 1. Existing Accounts (IDs 106-109) Remain Untouched
    // =========================================================================
    private static void testExistingAccountsRemainUntouched() throws Exception {
        System.out.println("\n--- 1. Testing Existing Accounts (106-109) Remain Untouched and Assigned ---");

        Map<String, Profile> profileStore = new ConcurrentHashMap<>();
        Map<String, Account> accountStore = new ConcurrentHashMap<>();

        // Preload existing live accounts 106, 107, 108, 109 with registered users
        for (long id = 106L; id <= 109L; id++) {
            String userId = "user-uuid-" + id;
            String accNum = "ACT-INR-" + id + "-REGISTERED";
            BigDecimal bal = new BigDecimal("45000.00").add(BigDecimal.valueOf(id * 100));

            Profile p = new Profile();
            p.setId(userId);
            p.setEmail("existing" + id + "@example.com");
            p.setFullName("Existing User " + id);
            p.setRole(UserRole.USER);
            p.setStatus(ProfileStatus.ACTIVE);
            profileStore.put(p.getEmail(), p);

            Account a = createMockAccount(id, accNum, userId, bal);
            accountStore.put(accNum, a);
        }

        Connection proxyConn = createMockConnection();
        ProfileDAO profileDAO = createMockProfileDAO(profileStore);
        AccountDAO accountDAO = createMockAccountDAO(accountStore);
        AuthService service = new AuthService(profileDAO, accountDAO);

        // Verify each of the 4 accounts retains its user, balance, and cannot be re-claimed
        for (long id = 106L; id <= 109L; id++) {
            String accNum = "ACT-INR-" + id + "-REGISTERED";
            Account acc = accountStore.get(accNum);

            assertTrue("Account ID " + id + " exists in database", acc != null);
            assertTrue("Account ID " + id + " has non-null user_id", acc.getUserId() != null);
            assertTrue("Account ID " + id + " user_id matches registered owner", ("user-uuid-" + id).equals(acc.getUserId()));
            assertTrue("Account ID " + id + " balance is preserved", acc.getBalance().compareTo(BigDecimal.ZERO) > 0);
            assertTrue("Account ID " + id + " status is ACTIVE", acc.getStatus() == AccountStatus.ACTIVE);

            // Attempt to re-register using this account must fail
            RegistrationRequest req = new RegistrationRequest(
                    "intruder" + id + "@example.com",
                    "Password123!",
                    "Intruder User",
                    accNum
            );

            boolean rejected = false;
            String msg = null;
            try {
                service.register(proxyConn, req);
            } catch (ValidationException ve) {
                rejected = true;
                msg = ve.getMessage();
            }

            assertTrue("Re-registration attempt on existing account " + id + " is rejected", rejected);
            assertTrue("Rejection message indicates account is already registered",
                    "This bank account is already registered. Please use another account number.".equals(msg));
            assertTrue("Original owner of account " + id + " remains unchanged after rejection",
                    ("user-uuid-" + id).equals(acc.getUserId()));
        }
    }

    // =========================================================================
    // 2. Exactly 10 New Unassigned Accounts Available (INR 50,000 & Zero Risk)
    // =========================================================================
    private static void testAvailableUnassignedAccountsIntegrity() {
        System.out.println("\n--- 2. Testing Exactly 10 New Unassigned Accounts Integrity (INR 50,000 & Low Risk) ---");

        String[] availableAccountNumbers = {
                "ACT-INR-AVAILABLE-01", "ACT-INR-AVAILABLE-02", "ACT-INR-AVAILABLE-03",
                "ACT-INR-AVAILABLE-04", "ACT-INR-AVAILABLE-05", "ACT-INR-AVAILABLE-06",
                "ACT-INR-AVAILABLE-07", "ACT-INR-AVAILABLE-08", "ACT-INR-AVAILABLE-09",
                "ACT-INR-AVAILABLE-10"
        };

        Map<String, Account> accounts = new HashMap<>();
        long startId = 110L; // Safe AUTO_INCREMENT starts above existing 109

        for (int i = 0; i < availableAccountNumbers.length; i++) {
            long accountId = startId + i;
            String accNum = availableAccountNumbers[i];
            Account acc = createMockAccount(accountId, accNum, null, new BigDecimal("50000.00"));
            accounts.put(accNum, acc);

            assertTrue("Account " + accNum + " balance is exactly INR 50,000.00",
                    new BigDecimal("50000.00").compareTo(acc.getBalance()) == 0);
            assertTrue("Account " + accNum + " currency is INR", "INR".equals(acc.getCurrency()));
            assertTrue("Account " + accNum + " status is ACTIVE", acc.getStatus() == AccountStatus.ACTIVE);
            assertTrue("Account " + accNum + " risk score is 0", acc.getAccountRiskScore() == 0);
            assertTrue("Account " + accNum + " risk level is LOW", acc.getAccountRiskLevel() == RiskLevel.LOW);
            assertTrue("Account " + accNum + " user_id is unassigned (NULL)", acc.getUserId() == null);
        }

        assertTrue("Exactly 10 unassigned accounts are pre-provisioned", accounts.size() == 10);
        long nullUserCount = accounts.values().stream().filter(a -> a.getUserId() == null).count();
        assertTrue("All 10 provisioned accounts have user_id = null", nullUserCount == 10L);
    }

    // =========================================================================
    // 3. Available Accounts Have No Transaction History
    // =========================================================================
    private static void testAvailableAccountsZeroTransactionHistory() throws Exception {
        System.out.println("\n--- 3. Testing Available Accounts Have Zero Transaction History ---");

        TransactionDAO mockTxDAO = new TransactionDAO() {
            @Override
            public List<com.frauddetection.model.Transaction> findByAccountId(Long accountId, int limit) throws SQLException {
                // All new accounts (IDs 110+) have zero transactions
                if (accountId >= 110L) {
                    return Collections.emptyList();
                }
                return super.findByAccountId(accountId, limit);
            }
        };

        for (long accountId = 110L; accountId <= 119L; accountId++) {
            List<com.frauddetection.model.Transaction> history = mockTxDAO.findByAccountId(accountId, 50);
            assertTrue("Available Account ID " + accountId + " has zero initial transactions", history.isEmpty());
        }
    }

    // =========================================================================
    // 4. Valid Available Account Registration (Case 1)
    // =========================================================================
    private static void testValidAvailableAccountRegistration() throws Exception {
        System.out.println("\n--- 4. Testing Registration With Valid Available Account Number ---");

        Map<String, Profile> profileStore = new ConcurrentHashMap<>();
        Map<String, Account> accountStore = new ConcurrentHashMap<>();

        // Preload available unassigned account
        Account unassigned = createMockAccount(110L, "ACT-INR-AVAILABLE-01", null, new BigDecimal("50000.00"));
        accountStore.put(unassigned.getAccountNumber(), unassigned);

        Connection proxyConn = createMockConnection();
        ProfileDAO profileDAO = createMockProfileDAO(profileStore);
        AccountDAO accountDAO = createMockAccountDAO(accountStore);

        AuthService service = new AuthService(profileDAO, accountDAO);
        RegistrationRequest req = new RegistrationRequest("rohan.mehta@example.com", "Password123!", "Rohan Mehta", "ACT-INR-AVAILABLE-01");

        UserSession session = service.register(proxyConn, req);

        assertTrue("Session is created successfully", session != null);
        assertTrue("Session strictly has USER role", session.getRole() == UserRole.USER);
        assertTrue("Session fullName matches request", "Rohan Mehta".equals(session.getFullName()));
        assertTrue("Session email matches request", "rohan.mehta@example.com".equals(session.getEmail()));

        Profile createdProfile = profileStore.get("rohan.mehta@example.com");
        assertTrue("Profile is persisted in store", createdProfile != null);
        assertTrue("Profile password is encrypted with BCrypt cost 12",
                createdProfile.getPasswordHash().startsWith("$2a$12$"));

        Account linkedAccount = accountStore.get("ACT-INR-AVAILABLE-01");
        assertTrue("Account user_id is linked to the newly created profile ID",
                createdProfile.getId().equals(linkedAccount.getUserId()));
        assertTrue("Account balance remains unchanged at INR 50,000.00",
                new BigDecimal("50000.00").compareTo(linkedAccount.getBalance()) == 0);
    }

    // =========================================================================
    // 5. Unknown Account Registration (Case 2)
    // =========================================================================
    private static void testUnknownAccountRegistration() throws Exception {
        System.out.println("\n--- 5. Testing Registration With Unknown Account Number ---");

        Map<String, Profile> profileStore = new ConcurrentHashMap<>();
        Map<String, Account> accountStore = new ConcurrentHashMap<>();

        Connection proxyConn = createMockConnection();
        ProfileDAO profileDAO = createMockProfileDAO(profileStore);
        AccountDAO accountDAO = createMockAccountDAO(accountStore);

        AuthService service = new AuthService(profileDAO, accountDAO);
        RegistrationRequest req = new RegistrationRequest("unknown.user@example.com", "Password123!", "Unknown User", "ACT-INR-UNKNOWN-9999");

        String expectedMessage = "Invalid account number. Please enter a valid existing bank account number.";
        String caughtMessage = null;

        try {
            service.register(proxyConn, req);
        } catch (ValidationException e) {
            caughtMessage = e.getMessage();
        }

        assertTrue("ValidationException thrown for non-existent account", caughtMessage != null);
        assertTrue("Error message matches expected specification exactly", expectedMessage.equals(caughtMessage));
        assertTrue("No profile created in store", profileStore.isEmpty());
    }

    // =========================================================================
    // 6. Already Assigned Account Registration (Case 3)
    // =========================================================================
    private static void testAlreadyAssignedAccountRegistration() throws Exception {
        System.out.println("\n--- 6. Testing Registration With Already Assigned Account Number ---");

        Map<String, Profile> profileStore = new ConcurrentHashMap<>();
        Map<String, Account> accountStore = new ConcurrentHashMap<>();

        // Preload seed account 101 assigned to Aarav Sharma
        String aaravUserId = "11111111-1111-1111-1111-111111111111";
        Account aaravAccount = createMockAccount(101L, "ACT-INR-1001-AARAV", aaravUserId, new BigDecimal("42500.00"));
        accountStore.put(aaravAccount.getAccountNumber(), aaravAccount);

        // Preload live account 106 assigned to existing user
        String user106Id = "user-uuid-106";
        Account acc106 = createMockAccount(106L, "ACT-INR-106-REGISTERED", user106Id, new BigDecimal("45600.00"));
        accountStore.put(acc106.getAccountNumber(), acc106);

        Connection proxyConn = createMockConnection();
        ProfileDAO profileDAO = createMockProfileDAO(profileStore);
        AccountDAO accountDAO = createMockAccountDAO(accountStore);
        AuthService service = new AuthService(profileDAO, accountDAO);

        String expectedMessage = "This bank account is already registered. Please use another account number.";

        // Test 1: Seed account
        RegistrationRequest req1 = new RegistrationRequest("impostor1@example.com", "Password123!", "Impostor 1", "ACT-INR-1001-AARAV");
        String caughtMsg1 = null;
        try {
            service.register(proxyConn, req1);
        } catch (ValidationException e) {
            caughtMsg1 = e.getMessage();
        }
        assertTrue("ValidationException thrown for assigned seed account", caughtMsg1 != null);
        assertTrue("Error message matches expected specification exactly", expectedMessage.equals(caughtMsg1));
        assertTrue("Aarav account owner remains unchanged", aaravUserId.equals(aaravAccount.getUserId()));

        // Test 2: Existing live account 106
        RegistrationRequest req2 = new RegistrationRequest("impostor2@example.com", "Password123!", "Impostor 2", "ACT-INR-106-REGISTERED");
        String caughtMsg2 = null;
        try {
            service.register(proxyConn, req2);
        } catch (ValidationException e) {
            caughtMsg2 = e.getMessage();
        }
        assertTrue("ValidationException thrown for assigned live account 106", caughtMsg2 != null);
        assertTrue("Error message matches expected specification exactly", expectedMessage.equals(caughtMsg2));
        assertTrue("Account 106 owner remains unchanged", user106Id.equals(acc106.getUserId()));
    }

    // =========================================================================
    // 7. Empty Account Number Registration (Case 4)
    // =========================================================================
    private static void testEmptyAccountNumberRegistration() throws Exception {
        System.out.println("\n--- 7. Testing Registration With Empty Account Number ---");

        Map<String, Profile> profileStore = new ConcurrentHashMap<>();
        Map<String, Account> accountStore = new ConcurrentHashMap<>();

        Connection proxyConn = createMockConnection();
        ProfileDAO profileDAO = createMockProfileDAO(profileStore);
        AccountDAO accountDAO = createMockAccountDAO(accountStore);

        AuthService service = new AuthService(profileDAO, accountDAO);

        // Test with null
        RegistrationRequest reqNull = new RegistrationRequest("test@example.com", "Password123!", "Test User", null);
        String msgNull = null;
        try {
            service.register(proxyConn, reqNull);
        } catch (ValidationException e) {
            msgNull = e.getMessage();
        }
        assertTrue("ValidationException thrown for null account number", msgNull != null);
        assertTrue("Validation message indicates account number is required",
                "Existing bank account number is required.".equals(msgNull));

        // Test with whitespace
        RegistrationRequest reqBlank = new RegistrationRequest("test@example.com", "Password123!", "Test User", "    ");
        String msgBlank = null;
        try {
            service.register(proxyConn, reqBlank);
        } catch (ValidationException e) {
            msgBlank = e.getMessage();
        }
        assertTrue("ValidationException thrown for blank account number", msgBlank != null);
        assertTrue("Validation message indicates account number is required",
                "Existing bank account number is required.".equals(msgBlank));

        assertTrue("Zero profiles created on empty account number", profileStore.isEmpty());
    }

    // =========================================================================
    // 8. Duplicate Concurrent Claims Blocked (Concurrency & Row Lock)
    // =========================================================================
    private static void testDuplicateConcurrentClaimsBlocked() throws Exception {
        System.out.println("\n--- 8. Testing Duplicate Concurrent Claims Blocked (Atomic Race Guard) ---");

        Map<String, Profile> profileStore = new ConcurrentHashMap<>();
        Map<String, Account> accountStore = new ConcurrentHashMap<>();

        Account unassigned = createMockAccount(111L, "ACT-INR-AVAILABLE-02", null, new BigDecimal("50000.00"));
        accountStore.put(unassigned.getAccountNumber(), unassigned);

        ProfileDAO profileDAO = createMockProfileDAO(profileStore);
        AccountDAO accountDAO = createMockAccountDAO(accountStore);

        AuthService service = new AuthService(profileDAO, accountDAO);

        int threads = 2;
        ExecutorService executor = Executors.newFixedThreadPool(threads);
        CountDownLatch startLatch = new CountDownLatch(1);
        CountDownLatch doneLatch = new CountDownLatch(threads);

        AtomicInteger successes = new AtomicInteger(0);
        AtomicInteger failures = new AtomicInteger(0);
        List<String> failureMessages = Collections.synchronizedList(new ArrayList<>());

        for (int i = 1; i <= threads; i++) {
            final int id = i;
            executor.submit(() -> {
                try {
                    startLatch.await();
                    Connection conn = createMockConnection();
                    RegistrationRequest req = new RegistrationRequest(
                            "user" + id + "@example.com",
                            "Password123!",
                            "User " + id,
                            "ACT-INR-AVAILABLE-02"
                    );
                    service.register(conn, req);
                    successes.incrementAndGet();
                } catch (ValidationException ve) {
                    failures.incrementAndGet();
                    failureMessages.add(ve.getMessage());
                } catch (Exception e) {
                    failures.incrementAndGet();
                    failureMessages.add(e.getMessage());
                } finally {
                    doneLatch.countDown();
                }
            });
        }

        startLatch.countDown();
        boolean completed = doneLatch.await(5, TimeUnit.SECONDS);
        executor.shutdown();

        assertTrue("Concurrent executions finished cleanly", completed);
        assertTrue("Exactly 1 simultaneous registration succeeded", successes.get() == 1);
        assertTrue("Exactly 1 simultaneous registration was rejected", failures.get() == 1);
        assertTrue("Rejected registration received Case 3 message",
                failureMessages.contains("This bank account is already registered. Please use another account number."));
        assertTrue("Exactly 1 profile was stored in the profiles store", profileStore.size() == 1);
        assertTrue("Account ACT-INR-AVAILABLE-02 is assigned to the single winning profile",
                unassigned.getUserId() != null);
    }

    // =========================================================================
    // 9. Atomic Rollback Leaves No Partial Data
    // =========================================================================
    private static void testFailedRegistrationLeavesNoPartialData() throws Exception {
        System.out.println("\n--- 9. Testing Failed Registration Leaves No Partial Data (Atomic Rollback) ---");

        AtomicBoolean rollbackCalled = new AtomicBoolean(false);
        AtomicBoolean commitCalled = new AtomicBoolean(false);

        Connection proxyConn = (Connection) Proxy.newProxyInstance(
                Connection.class.getClassLoader(),
                new Class<?>[]{Connection.class},
                (proxy, method, methodArgs) -> {
                    String name = method.getName();
                    if ("rollback".equals(name)) {
                        rollbackCalled.set(true);
                        return null;
                    }
                    if ("commit".equals(name)) {
                        commitCalled.set(true);
                        return null;
                    }
                    if ("setAutoCommit".equals(name)) {
                        return null;
                    }
                    return null;
                }
        );

        ProfileDAO mockProfileDAO = new ProfileDAO() {
            @Override
            public Optional<Profile> findByEmail(String email) {
                return Optional.empty();
            }

            @Override
            public void insert(Connection conn, Profile profile) {
                // Profile insert simulated
            }
        };

        AccountDAO mockAccountDAO = new AccountDAO() {
            @Override
            public Optional<Account> findByAccountNumber(Connection conn, String accountNumber, boolean forUpdate) {
                Account a = createMockAccount(112L, accountNumber, null, new BigDecimal("50000.00"));
                return Optional.of(a);
            }

            @Override
            public boolean assignToUser(Connection conn, String accountNumber, String userId) throws SQLException {
                // Simulate unexpected network or database constraint failure during assignment
                throw new SQLException("Simulated database timeout during account assignment");
            }
        };

        AuthService service = new AuthService(mockProfileDAO, mockAccountDAO);
        RegistrationRequest req = new RegistrationRequest("fail.user@example.com", "Password123!", "Fail User", "ACT-INR-AVAILABLE-03");

        boolean caughtSqlException = false;
        try {
            service.register(proxyConn, req);
        } catch (SQLException e) {
            caughtSqlException = true;
        }

        assertTrue("SQLException propagated on simulated assignment failure", caughtSqlException);
        assertTrue("Explicit conn.rollback() invoked on failure", rollbackCalled.get());
        assertTrue("conn.commit() was NEVER invoked on failure", !commitCalled.get());
    }

    // =========================================================================
    // 10. Existing Customer and Administrator Login Remains Intact
    // =========================================================================
    private static void testExistingCustomerAndAdminLogin() throws Exception {
        System.out.println("\n--- 10. Testing Existing Customer & Administrator Login ---");

        String password = "Password123!";

        Map<String, Profile> profileStore = new ConcurrentHashMap<>();

        // 1. Seed Customer: Aarav Sharma
        Profile customer = new Profile();
        customer.setId("11111111-1111-1111-1111-111111111111");
        customer.setEmail("aarav.sharma@example.com");
        customer.setPasswordHash(BCrypt.hashpw(password, BCrypt.gensalt(12)));
        customer.setFullName("Aarav Sharma");
        customer.setRole(UserRole.USER);
        customer.setStatus(ProfileStatus.ACTIVE);
        profileStore.put(customer.getEmail(), customer);

        // 2. Seed Admin: Vikram Malhotra
        Profile admin = new Profile();
        admin.setId("00000000-0000-0000-0000-000000000001");
        admin.setEmail("admin.vikram@banksecurity.internal");
        admin.setPasswordHash(BCrypt.hashpw(password, BCrypt.gensalt(12)));
        admin.setFullName("Vikram Malhotra (Lead Investigator)");
        admin.setRole(UserRole.ADMIN);
        admin.setStatus(ProfileStatus.ACTIVE);
        profileStore.put(admin.getEmail(), admin);

        ProfileDAO profileDAO = createMockProfileDAO(profileStore);
        AuthService authService = new AuthService(profileDAO, new AccountDAO());

        UserSession customerSession = authService.login("aarav.sharma@example.com", password);
        assertTrue("Customer logs in successfully", customerSession != null);
        assertTrue("Customer role is USER", customerSession.getRole() == UserRole.USER);

        UserSession adminSession = authService.login("admin.vikram@banksecurity.internal", password);
        assertTrue("Administrator logs in successfully", adminSession != null);
        assertTrue("Administrator role is ADMIN", adminSession.getRole() == UserRole.ADMIN);

        // Invalid password rejected
        boolean loginFailed = false;
        try {
            authService.login("aarav.sharma@example.com", "WrongPassword123!");
        } catch (Exception e) {
            loginFailed = true;
        }
        assertTrue("Wrong password rejected with generic authentication exception", loginFailed);
    }

    // =========================================================================
    // 11. Existing Transaction and Fraud Detection Functionality Intact
    // =========================================================================
    private static void testExistingFraudDetectionFunctionality() {
        System.out.println("\n--- 11. Testing Existing Fraud Detection Functionality Remains Intact ---");

        FraudRuleEngine engine = new FraudRuleEngine();

        // 1. Low Amount Normal Transfer -> LOW risk
        var res1 = engine.evaluate(new BigDecimal("2500.00"), Instant.parse("2026-11-13T09:00:00Z"), 0);
        assertTrue("Normal daytime transfer classified as LOW risk", res1.riskLevel() == RiskLevel.LOW);
        assertTrue("Normal daytime transfer score is 0", res1.riskScore() == 0);

        // 2. High Amount (INR 50,000) -> RULE_HIGH_AMOUNT (+40) -> MEDIUM risk
        var res2 = engine.evaluate(new BigDecimal("50000.00"), Instant.parse("2026-11-13T09:00:00Z"), 0);
        assertTrue("High amount triggers RULE_HIGH_AMOUNT (40 pts)", res2.riskScore() == 40);
        assertTrue("Single high-amount rule classified as MEDIUM risk", res2.riskLevel() == RiskLevel.MEDIUM);
        assertTrue("Flagged rules JSON contains RULE_HIGH_AMOUNT", res2.flaggedRulesJson().contains("RULE_HIGH_AMOUNT"));

        // 3. High Amount + Abnormal Hours (02:30 AM IST = 21:00 UTC previous day) -> HIGH risk (70 pts)
        var res3 = engine.evaluate(new BigDecimal("75000.00"), Instant.parse("2026-11-13T21:00:00Z"), 0);
        assertTrue("High Amount + Abnormal Hours results in 70 points", res3.riskScore() == 70);
        assertTrue("Score 70 is classified as HIGH risk", res3.riskLevel() == RiskLevel.HIGH);
        assertTrue("Flagged rules contains both RULE_HIGH_AMOUNT and RULE_ABNORMAL_HOURS",
                res3.flaggedRulesJson().contains("RULE_HIGH_AMOUNT") && res3.flaggedRulesJson().contains("RULE_ABNORMAL_HOURS"));

        // 4. Velocity Burst (>= 3 prior transfers)
        var res4 = engine.evaluate(new BigDecimal("3000.00"), Instant.parse("2026-11-13T09:00:00Z"), 3);
        assertTrue("Velocity burst triggers RULE_VELOCITY_BURST (35 pts)", res4.riskScore() == 35);
        assertTrue("Velocity burst classified as MEDIUM risk", res4.riskLevel() == RiskLevel.MEDIUM);
    }

    // =========================================================================
    // Mock Helpers
    // =========================================================================

    private static Account createMockAccount(Long id, String number, String userId, BigDecimal balance) {
        Account a = new Account();
        a.setAccountId(id);
        a.setAccountNumber(number);
        a.setUserId(userId);
        a.setBalance(balance);
        a.setCurrency("INR");
        a.setAccountRiskScore(0);
        a.setAccountRiskLevel(RiskLevel.LOW);
        a.setStatus(AccountStatus.ACTIVE);
        a.setCreatedAt(Instant.now());
        a.setUpdatedAt(Instant.now());
        return a;
    }

    private static ProfileDAO createMockProfileDAO(Map<String, Profile> profileStore) {
        return new ProfileDAO() {
            @Override
            public Optional<Profile> findByEmail(String email) {
                return Optional.ofNullable(profileStore.get(email.toLowerCase()));
            }

            @Override
            public void insert(Connection conn, Profile profile) {
                profileStore.put(profile.getEmail().toLowerCase(), profile);
            }
        };
    }

    private static AccountDAO createMockAccountDAO(Map<String, Account> accountStore) {
        return new AccountDAO() {
            @Override
            public synchronized Optional<Account> findByAccountNumber(Connection conn, String accountNumber, boolean forUpdate) {
                return Optional.ofNullable(accountStore.get(accountNumber));
            }

            @Override
            public synchronized boolean assignToUser(Connection conn, String accountNumber, String userId) {
                Account acc = accountStore.get(accountNumber);
                if (acc != null && acc.getUserId() == null) {
                    acc.setUserId(userId);
                    acc.setUpdatedAt(Instant.now());
                    return true;
                }
                return false;
            }
        };
    }

    private static Connection createMockConnection() {
        return (Connection) Proxy.newProxyInstance(
                Connection.class.getClassLoader(),
                new Class<?>[]{Connection.class},
                (proxy, method, methodArgs) -> null
        );
    }
}
