package com.frauddetection.ui.controller;

import com.frauddetection.security.AuthenticationException;
import com.frauddetection.security.UserSession;
import com.frauddetection.service.AuthService;
import com.frauddetection.ui.ViewManager;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.control.TextField;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Controller for the Login Screen.
 * Authenticates credentials via BCrypt through AuthService in a non-blocking background task.
 */
public class LoginController {

    private static final Logger logger = LoggerFactory.getLogger(LoginController.class);

    @FXML private TextField emailField;
    @FXML private PasswordField passwordField;
    @FXML private Label errorLabel;
    @FXML private ProgressIndicator progressIndicator;
    @FXML private Button loginButton;
    @FXML private Button registerButton;

    private ViewManager viewManager;
    private final AuthService authService = new AuthService();

    public void init(ViewManager viewManager) {
        this.viewManager = viewManager;
    }

    @FXML
    private void handleLogin() {
        hideError();

        String email = emailField.getText() != null ? emailField.getText().trim() : "";
        String password = passwordField.getText();

        if (email.isEmpty() || password == null || password.isEmpty()) {
            showError("Please enter both email and password.");
            return;
        }

        setLoading(true);

        viewManager.executeAsync(
                () -> authService.login(email, password),
                this::onLoginSuccess,
                this::onLoginFailure
        );
    }

    private void onLoginSuccess(UserSession session) {
        setLoading(false);
        viewManager.setCurrentSession(session);

        logger.info("Login succeeded for {} with role {}", session.getEmail(), session.getRole());

        if (session.isAdmin()) {
            viewManager.showAdminDashboard();
        } else {
            viewManager.showUserDashboard();
        }
    }

    private void onLoginFailure(Throwable t) {
        setLoading(false);
        if (t instanceof AuthenticationException) {
            showError(t.getMessage());
        } else {
            logger.warn("Database or network error during login: {}", t.getMessage());
            showError("Unable to connect to database or verify credentials: " + t.getMessage());
        }
    }

    @FXML
    private void handleGoToRegister() {
        if (viewManager != null) {
            viewManager.showRegister();
        }
    }

    @FXML
    private void fillCustomerDemo() {
        emailField.setText("aarav.sharma@example.com");
        passwordField.clear();
        hideError();
    }

    @FXML
    private void fillAdminDemo() {
        emailField.setText("admin.vikram@banksecurity.internal");
        passwordField.clear();
        hideError();
    }

    private void setLoading(boolean loading) {
        loginButton.setDisable(loading);
        emailField.setDisable(loading);
        passwordField.setDisable(loading);
        progressIndicator.setVisible(loading);
        progressIndicator.setManaged(loading);
    }

    private void showError(String message) {
        errorLabel.setText(message);
        errorLabel.setVisible(true);
        errorLabel.setManaged(true);
    }

    private void hideError() {
        errorLabel.setText("");
        errorLabel.setVisible(false);
        errorLabel.setManaged(false);
    }
}

