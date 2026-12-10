package com.frauddetection.ui.controller;

import com.frauddetection.security.UserSession;
import com.frauddetection.security.ValidationException;
import com.frauddetection.service.AuthService;
import com.frauddetection.service.RegistrationRequest;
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
 * Controller for Customer Registration.
 * Guarantees USER role enforcement and atomic account creation via AuthService.
 */
public class RegisterController {

    private static final Logger logger = LoggerFactory.getLogger(RegisterController.class);

    @FXML private TextField fullNameField;
    @FXML private TextField emailField;
    @FXML private PasswordField passwordField;
    @FXML private PasswordField confirmPasswordField;
    @FXML private TextField accountNumberField;
    @FXML private Label statusLabel;
    @FXML private ProgressIndicator progressIndicator;
    @FXML private Button registerButton;
    @FXML private Button backToLoginButton;

    private ViewManager viewManager;
    private final AuthService authService = new AuthService();

    public void init(ViewManager viewManager) {
        this.viewManager = viewManager;
    }

    @FXML
    private void handleRegister() {
        hideStatus();

        String fullName = fullNameField.getText() != null ? fullNameField.getText().trim() : "";
        String email = emailField.getText() != null ? emailField.getText().trim() : "";
        String password = passwordField.getText();
        String confirmPassword = confirmPasswordField.getText();
        String accountNumber = accountNumberField.getText() != null ? accountNumberField.getText().trim() : "";

        if (fullName.isEmpty() || email.isEmpty() || password == null || password.isEmpty()) {
            showError("All fields are required.");
            return;
        }

        if (accountNumber.isEmpty()) {
            showError("Existing bank account number is required.");
            return;
        }

        if (password.length() < 8) {
            showError("Password must be at least 8 characters long.");
            return;
        }

        if (!password.equals(confirmPassword)) {
            showError("Passwords do not match. Please verify.");
            return;
        }

        setLoading(true);

        RegistrationRequest request = new RegistrationRequest(email, password, fullName, accountNumber);

        viewManager.executeAsync(
                () -> authService.register(request),
                this::onRegisterSuccess,
                this::onRegisterFailure
        );
    }

    private void onRegisterSuccess(UserSession session) {
        setLoading(false);
        logger.info("Successfully registered user: userId={}", session.getUserId());
        viewManager.setCurrentSession(session);
        viewManager.showInfoDialog(
                "Registration Successful",
                "Account Linked Successfully",
                "Welcome to BankGuard AI, " + session.getFullName() + "!\n" +
                "Your existing bank account has been verified and linked to your profile."
        );
        viewManager.showUserDashboard();
    }

    private void onRegisterFailure(Throwable t) {
        setLoading(false);
        if (t instanceof ValidationException) {
            showError(t.getMessage());
        } else {
            logger.warn("Database error during registration: {}", t.getMessage());
            showError("Registration failed: " + t.getMessage());
        }
    }

    @FXML
    private void handleBackToLogin() {
        if (viewManager != null) {
            viewManager.showLogin();
        }
    }

    private void setLoading(boolean loading) {
        registerButton.setDisable(loading);
        fullNameField.setDisable(loading);
        emailField.setDisable(loading);
        passwordField.setDisable(loading);
        confirmPasswordField.setDisable(loading);
        accountNumberField.setDisable(loading);
        progressIndicator.setVisible(loading);
        progressIndicator.setManaged(loading);
    }

    private void showError(String message) {
        statusLabel.setText(message);
        statusLabel.getStyleClass().removeAll("alert-success", "alert-error");
        statusLabel.getStyleClass().add("alert-error");
        statusLabel.setVisible(true);
        statusLabel.setManaged(true);
    }

    private void hideStatus() {
        statusLabel.setText("");
        statusLabel.setVisible(false);
        statusLabel.setManaged(false);
    }
}

