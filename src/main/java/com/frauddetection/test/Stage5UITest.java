package com.frauddetection.test;

import com.frauddetection.model.Transaction;
import com.frauddetection.model.enums.ReviewStatus;
import com.frauddetection.model.enums.RiskLevel;
import com.frauddetection.model.enums.TransactionChannel;
import com.frauddetection.model.enums.UserRole;
import com.frauddetection.security.AuthorizationException;
import com.frauddetection.security.RoleGuard;
import com.frauddetection.security.UserSession;
import com.frauddetection.ui.ViewManager;
import javafx.application.Platform;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.stage.Stage;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.math.BigDecimal;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Stage 5 UI & Navigation Verification Test Suite.
 * Validates FXML files, controller bindings, CSS presence, and navigation guards offline.
 */
public class Stage5UITest {

    private static int testsRun = 0;
    private static int testsPassed = 0;

    public static void main(String[] args) {
        System.out.println("================================================================================");
        System.out.println("   STAGE 5 UI & NAVIGATION VERIFICATION TEST SUITE");
        System.out.println("================================================================================");

        try {
            testResourcesExist();
            testFxmlWellFormedness();
            testNavigationRoleGuards();
            testHeadlessJavaFXLoading();
            testDemoLoginSecurity();

            System.out.println("\n================================================================================");
            System.out.printf(">>> ALL STAGE 5 TESTS PASSED: %d/%d tests successful! <<<\n", testsPassed, testsRun);
            System.out.println("================================================================================");

        } catch (Throwable t) {
            System.err.println("\n[STAGE 5 TEST SUITE FAILURE]");
            t.printStackTrace();
            System.exit(1);
        } finally {
            try {
                Platform.exit();
            } catch (Throwable ignored) {}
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

    private static void testResourcesExist() {
        System.out.println("\n--- 1. Testing Resource Assets on Classpath ---");

        String[] resources = {
                "/css/styles.css",
                "/fxml/LoginView.fxml",
                "/fxml/RegisterView.fxml",
                "/fxml/UserDashboardView.fxml",
                "/fxml/AdminDashboardView.fxml",
                "/fxml/InvestigationView.fxml"
        };

        for (String res : resources) {
            URL url = Stage5UITest.class.getResource(res);
            assertTrue("Resource exists on classpath: " + res, url != null);
        }
    }

    private static void testFxmlWellFormedness() throws Exception {
        System.out.println("\n--- 2. Testing XML Well-Formedness of FXML Documents ---");

        String[] fxmlFiles = {
                "/fxml/LoginView.fxml",
                "/fxml/RegisterView.fxml",
                "/fxml/UserDashboardView.fxml",
                "/fxml/AdminDashboardView.fxml",
                "/fxml/InvestigationView.fxml"
        };

        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        DocumentBuilder builder = factory.newDocumentBuilder();

        for (String fxml : fxmlFiles) {
            try (InputStream in = Stage5UITest.class.getResourceAsStream(fxml)) {
                assertTrue("FXML can be opened: " + fxml, in != null);
                builder.parse(in);
                assertTrue("FXML document parsed successfully without XML syntax errors: " + fxml, true);
            }
        }
    }

    private static void testNavigationRoleGuards() {
        System.out.println("\n--- 3. Testing Navigation Security & RoleGuard Protection ---");

        UserSession customer = new UserSession("user-101", "aarav@example.com", "Aarav Sharma", UserRole.USER);
        UserSession admin = new UserSession("admin-001", "vikram@banksecurity.internal", "Vikram Malhotra", UserRole.ADMIN);

        // Verify Customer access
        try {
            RoleGuard.requireRole(customer, UserRole.USER);
            assertTrue("Customer session passes USER dashboard requirement", true);
        } catch (AuthorizationException e) {
            assertTrue("Customer session passes USER dashboard requirement", false);
        }

        // Verify Customer blocked from Admin Dashboard
        try {
            RoleGuard.requireAdmin(customer);
            assertTrue("Customer blocked from Admin Dashboard", false);
        } catch (AuthorizationException e) {
            assertTrue("Customer blocked from Admin Dashboard with AuthorizationException", true);
        }

        // Verify Admin access
        try {
            RoleGuard.requireAdmin(admin);
            assertTrue("Admin session passes ADMIN dashboard requirement", true);
        } catch (AuthorizationException e) {
            assertTrue("Admin session passes ADMIN dashboard requirement", false);
        }

        // Verify Unauthenticated (null) session blocked
        try {
            RoleGuard.requireRole(null, UserRole.USER);
            assertTrue("Null session blocked from User Dashboard", false);
        } catch (AuthorizationException e) {
            assertTrue("Null session blocked from User Dashboard with AuthorizationException", true);
        }

        try {
            RoleGuard.requireAdmin(null);
            assertTrue("Null session blocked from Admin Dashboard", false);
        } catch (AuthorizationException e) {
            assertTrue("Null session blocked from Admin Dashboard with AuthorizationException", true);
        }
    }

    private static void testHeadlessJavaFXLoading() throws Exception {
        System.out.println("\n--- 4. Testing JavaFX Toolkit Initialization and FXML Parsing ---");

        CountDownLatch initLatch = new CountDownLatch(1);
        AtomicBoolean started = new AtomicBoolean(false);

        try {
            Platform.startup(() -> {
                started.set(true);
                initLatch.countDown();
            });
        } catch (IllegalStateException e) {
            // Already started
            started.set(true);
            initLatch.countDown();
        }

        boolean initSuccess = initLatch.await(5, TimeUnit.SECONDS);
        assertTrue("JavaFX Toolkit initialized in headless mode", initSuccess && started.get());

        if (initSuccess) {
            CountDownLatch fxmlLatch = new CountDownLatch(1);
            AtomicBoolean allLoaded = new AtomicBoolean(true);

            Platform.runLater(() -> {
                try {
                    // Test loading LoginView
                    FXMLLoader loginLoader = new FXMLLoader(Stage5UITest.class.getResource("/fxml/LoginView.fxml"));
                    Parent loginRoot = loginLoader.load();
                    if (loginRoot == null || loginLoader.getController() == null) {
                        allLoaded.set(false);
                    }

                    // Test loading RegisterView
                    FXMLLoader registerLoader = new FXMLLoader(Stage5UITest.class.getResource("/fxml/RegisterView.fxml"));
                    Parent registerRoot = registerLoader.load();
                    if (registerRoot == null || registerLoader.getController() == null) {
                        allLoaded.set(false);
                    }

                    // Test loading UserDashboardView
                    FXMLLoader userLoader = new FXMLLoader(Stage5UITest.class.getResource("/fxml/UserDashboardView.fxml"));
                    Parent userRoot = userLoader.load();
                    if (userRoot == null || userLoader.getController() == null) {
                        allLoaded.set(false);
                    }

                    // Test loading AdminDashboardView
                    FXMLLoader adminLoader = new FXMLLoader(Stage5UITest.class.getResource("/fxml/AdminDashboardView.fxml"));
                    Parent adminRoot = adminLoader.load();
                    if (adminRoot == null || adminLoader.getController() == null) {
                        allLoaded.set(false);
                    }

                    // Test loading InvestigationView
                    FXMLLoader invLoader = new FXMLLoader(Stage5UITest.class.getResource("/fxml/InvestigationView.fxml"));
                    Parent invRoot = invLoader.load();
                    if (invRoot == null || invLoader.getController() == null) {
                        allLoaded.set(false);
                    }

                } catch (Throwable t) {
                    System.err.println("Error loading FXML in JavaFX runtime: " + t.getMessage());
                    t.printStackTrace();
                    allLoaded.set(false);
                } finally {
                    fxmlLatch.countDown();
                }
            });

            boolean fxmlSuccess = fxmlLatch.await(10, TimeUnit.SECONDS);
            assertTrue("All 5 FXML views loaded and controllers instantiated on JavaFX thread", fxmlSuccess && allLoaded.get());
        }
    }

    private static void testDemoLoginSecurity() throws Exception {
        System.out.println("\n--- 5. Testing Demo Login Security & Credential Hygiene ---");

        // 1. Verify FXML does not contain hardcoded demo password
        try (InputStream in = Stage5UITest.class.getResourceAsStream("/fxml/LoginView.fxml")) {
            byte[] bytes = in.readAllBytes();
            String fxmlText = new String(bytes, StandardCharsets.UTF_8);
            assertTrue("LoginView.fxml does not contain hardcoded password 'Password123!'", !fxmlText.contains("Password123!"));
        }

        // 2. Test controller demo buttons on JavaFX thread
        CountDownLatch latch = new CountDownLatch(1);
        AtomicBoolean passTest = new AtomicBoolean(true);

        Platform.runLater(() -> {
            try {
                FXMLLoader loader = new FXMLLoader(Stage5UITest.class.getResource("/fxml/LoginView.fxml"));
                loader.load();
                Object controller = loader.getController();

                Field emailField = controller.getClass().getDeclaredField("emailField");
                emailField.setAccessible(true);
                TextField emailTf = (TextField) emailField.get(controller);

                Field passField = controller.getClass().getDeclaredField("passwordField");
                passField.setAccessible(true);
                PasswordField passPf = (PasswordField) passField.get(controller);

                Method fillCustomer = controller.getClass().getDeclaredMethod("fillCustomerDemo");
                fillCustomer.setAccessible(true);

                Method fillAdmin = controller.getClass().getDeclaredMethod("fillAdminDemo");
                fillAdmin.setAccessible(true);

                // Pre-fill password with dummy to ensure fill methods clear it
                passPf.setText("DummyExistingPassword");

                // Execute Customer Demo Fill
                fillCustomer.invoke(controller);
                if (!"aarav.sharma@example.com".equals(emailTf.getText())) {
                    System.err.println("Expected Aarav's email but was: " + emailTf.getText());
                    passTest.set(false);
                }
                if (passPf.getText() != null && !passPf.getText().isEmpty()) {
                    System.err.println("Customer demo button failed to clear password field!");
                    passTest.set(false);
                }

                // Pre-fill password again
                passPf.setText("DummyExistingPassword");

                // Execute Admin Demo Fill
                fillAdmin.invoke(controller);
                if (!"admin.vikram@banksecurity.internal".equals(emailTf.getText())) {
                    System.err.println("Expected Vikram's admin email but was: " + emailTf.getText());
                    passTest.set(false);
                }
                if (passPf.getText() != null && !passPf.getText().isEmpty()) {
                    System.err.println("Admin demo button failed to clear password field!");
                    passTest.set(false);
                }

            } catch (Throwable t) {
                System.err.println("Demo button security test error: " + t.getMessage());
                t.printStackTrace();
                passTest.set(false);
            } finally {
                latch.countDown();
            }
        });

        boolean completed = latch.await(10, TimeUnit.SECONDS);
        assertTrue("Customer demo button autofills email only and clears/leaves password field empty", completed && passTest.get());
    }
}

