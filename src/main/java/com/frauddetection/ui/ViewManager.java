package com.frauddetection.ui;

import com.frauddetection.config.DatabaseConfig;
import com.frauddetection.model.Transaction;
import com.frauddetection.model.enums.UserRole;
import com.frauddetection.security.AuthorizationException;
import com.frauddetection.security.RoleGuard;
import com.frauddetection.security.UserSession;
import com.frauddetection.ui.controller.AdminDashboardController;
import com.frauddetection.ui.controller.InvestigationController;
import com.frauddetection.ui.controller.LoginController;
import com.frauddetection.ui.controller.RegisterController;
import com.frauddetection.ui.controller.UserDashboardController;
import javafx.application.Platform;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.stage.Stage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Centralized Navigation and Session Manager.
 * Controls screen transitions, guards role-based access, and coordinates
 * asynchronous background database tasks off the JavaFX Application Thread.
 */
public class ViewManager {

    private static final Logger logger = LoggerFactory.getLogger(ViewManager.class);

    private static final String APP_TITLE = "BankGuard AI — Anti-Fraud & Forensic Investigation System";
    private static final String CSS_PATH = "/css/styles.css";

    private final Stage primaryStage;
    private UserSession currentSession;

    // Shared daemon thread pool for non-blocking database queries
    private final ExecutorService executorService = Executors.newFixedThreadPool(4, r -> {
        Thread thread = new Thread(r);
        thread.setName("BankGuard-DB-Worker");
        thread.setDaemon(true);
        return thread;
    });

    public ViewManager(Stage primaryStage) {
        this.primaryStage = primaryStage;
        this.primaryStage.setTitle(APP_TITLE);
        this.primaryStage.setMinWidth(960);
        this.primaryStage.setMinHeight(640);
    }

    public UserSession getCurrentSession() {
        return currentSession;
    }

    public void setCurrentSession(UserSession currentSession) {
        this.currentSession = currentSession;
    }

    public ExecutorService getExecutorService() {
        return executorService;
    }

    /**
     * Executes a background task asynchronously and delivers the result or error to JavaFX Application Thread.
     */
    public <T> void executeAsync(java.util.concurrent.Callable<T> task, Consumer<T> onSuccess, Consumer<Throwable> onError) {
        executorService.submit(() -> {
            try {
                T result = task.call();
                Platform.runLater(() -> onSuccess.accept(result));
            } catch (Throwable t) {
                logger.error("Background task error: {}", t.getMessage(), t);
                Platform.runLater(() -> onError.accept(t));
            }
        });
    }

    // =========================================================================
    // View Transitions
    // =========================================================================

    public void showLogin() {
        try {
            FXMLLoader loader = new FXMLLoader(getClass().getResource("/fxml/LoginView.fxml"));
            Parent root = loader.load();

            LoginController controller = loader.getController();
            controller.init(this);

            setScene(root, "User & Investigator Login");
        } catch (IOException e) {
            logger.error("Failed to load LoginView.fxml: {}", e.getMessage(), e);
            showErrorDialog("Navigation Error", "Could not load Login view", e.getMessage());
        }
    }

    public void showRegister() {
        try {
            FXMLLoader loader = new FXMLLoader(getClass().getResource("/fxml/RegisterView.fxml"));
            Parent root = loader.load();

            RegisterController controller = loader.getController();
            controller.init(this);

            setScene(root, "Register New Customer Account");
        } catch (IOException e) {
            logger.error("Failed to load RegisterView.fxml: {}", e.getMessage(), e);
            showErrorDialog("Navigation Error", "Could not load Registration view", e.getMessage());
        }
    }

    public void showUserDashboard() {
        try {
            RoleGuard.requireRole(currentSession, UserRole.USER);
        } catch (AuthorizationException e) {
            logger.warn("Unauthorized attempt to access User Dashboard: {}", e.getMessage());
            showErrorDialog("Authorization Denied", "Access Denied", e.getMessage());
            showLogin();
            return;
        }

        try {
            FXMLLoader loader = new FXMLLoader(getClass().getResource("/fxml/UserDashboardView.fxml"));
            Parent root = loader.load();

            UserDashboardController controller = loader.getController();
            controller.init(this, currentSession);

            setScene(root, "Customer Dashboard — " + currentSession.getFullName());
        } catch (IOException e) {
            logger.error("Failed to load UserDashboardView.fxml: {}", e.getMessage(), e);
            showErrorDialog("Navigation Error", "Could not load Customer Dashboard", e.getMessage());
        }
    }

    public void showAdminDashboard() {
        try {
            RoleGuard.requireAdmin(currentSession);
        } catch (AuthorizationException e) {
            logger.warn("Unauthorized attempt to access Admin Dashboard: {}", e.getMessage());
            showErrorDialog("Authorization Denied", "Administrator Access Required", e.getMessage());
            showLogin();
            return;
        }

        try {
            FXMLLoader loader = new FXMLLoader(getClass().getResource("/fxml/AdminDashboardView.fxml"));
            Parent root = loader.load();

            AdminDashboardController controller = loader.getController();
            controller.init(this, currentSession);

            setScene(root, "Security Operations Console — Administrator");
        } catch (IOException e) {
            logger.error("Failed to load AdminDashboardView.fxml: {}", e.getMessage(), e);
            showErrorDialog("Navigation Error", "Could not load Admin Dashboard", e.getMessage());
        }
    }

    public void showInvestigationView(Transaction transaction) {
        try {
            RoleGuard.requireAdmin(currentSession);
        } catch (AuthorizationException e) {
            logger.warn("Unauthorized attempt to access Investigation View: {}", e.getMessage());
            showErrorDialog("Authorization Denied", "Administrator Access Required", e.getMessage());
            showLogin();
            return;
        }

        if (transaction == null) {
            showErrorDialog("Investigation Error", "No transaction selected", "Please select a valid transaction to investigate.");
            return;
        }

        try {
            FXMLLoader loader = new FXMLLoader(getClass().getResource("/fxml/InvestigationView.fxml"));
            Parent root = loader.load();

            InvestigationController controller = loader.getController();
            controller.init(this, currentSession, transaction);

            setScene(root, "Forensic Investigation — Transaction #" + transaction.getTransactionId());
        } catch (IOException e) {
            logger.error("Failed to load InvestigationView.fxml: {}", e.getMessage(), e);
            showErrorDialog("Navigation Error", "Could not load Investigation View", e.getMessage());
        }
    }

    public void logout() {
        logger.info("Logging out user: {}", currentSession != null ? currentSession.getEmail() : "None");
        this.currentSession = null;
        showLogin();
    }

    private void setScene(Parent root, String viewTitle) {
        Scene scene = primaryStage.getScene();
        if (scene == null) {
            scene = new Scene(root);
            primaryStage.setScene(scene);
        } else {
            scene.setRoot(root);
        }

        // Apply external CSS stylesheet
        if (!scene.getStylesheets().contains(getClass().getResource(CSS_PATH).toExternalForm())) {
            scene.getStylesheets().add(getClass().getResource(CSS_PATH).toExternalForm());
        }

        primaryStage.setTitle(APP_TITLE + " — " + viewTitle);
        primaryStage.show();
    }

    public void showErrorDialog(String title, String header, String content) {
        Platform.runLater(() -> {
            Alert alert = new Alert(Alert.AlertType.ERROR);
            alert.initOwner(primaryStage);
            alert.setTitle(title);
            alert.setHeaderText(header);
            alert.setContentText(content);
            alert.showAndWait();
        });
    }

    public void showInfoDialog(String title, String header, String content) {
        Platform.runLater(() -> {
            Alert alert = new Alert(Alert.AlertType.INFORMATION);
            alert.initOwner(primaryStage);
            alert.setTitle(title);
            alert.setHeaderText(header);
            alert.setContentText(content);
            alert.showAndWait();
        });
    }

    public void shutdown() {
        logger.info("Shutting down ViewManager background executors and HikariCP pool...");
        executorService.shutdown();
        try {
            if (!executorService.awaitTermination(2, TimeUnit.SECONDS)) {
                executorService.shutdownNow();
            }
        } catch (InterruptedException e) {
            executorService.shutdownNow();
            Thread.currentThread().interrupt();
        }
        DatabaseConfig.closePool();
    }
}

