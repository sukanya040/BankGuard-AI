package com.frauddetection.ui.controller;

import com.frauddetection.dao.AccountDAO;
import com.frauddetection.dao.NotificationDAO;
import com.frauddetection.dao.TransactionDAO;
import com.frauddetection.model.Account;
import com.frauddetection.model.Notification;
import com.frauddetection.model.Transaction;
import com.frauddetection.model.enums.RiskLevel;
import com.frauddetection.model.enums.UserRole;
import com.frauddetection.security.RoleGuard;
import com.frauddetection.security.UserSession;
import com.frauddetection.security.ValidationException;
import com.frauddetection.service.TransferPostCommitException;
import com.frauddetection.service.TransferRequest;
import com.frauddetection.service.TransferResult;
import com.frauddetection.service.TransferService;
import com.frauddetection.ui.ViewManager;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.fxml.FXML;
import javafx.scene.control.*;
import javafx.scene.layout.HBox;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.math.BigDecimal;
import java.text.DecimalFormat;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Optional;

/**
 * Controller for Customer Dashboard.
 * Strictly enforces customer data isolation: users can only see their own accounts and transfers.
 * NEVER exposes internal fraud engine flagged_rules or scoring thresholds to customers.
 */
public class UserDashboardController {

    private static final Logger logger = LoggerFactory.getLogger(UserDashboardController.class);
    private static final DecimalFormat CURRENCY_FORMAT = new DecimalFormat("₹ #,##0.00");
    private static final DateTimeFormatter TIME_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
            .withZone(ZoneId.of("UTC"));

    @FXML private Label welcomeLabel;
    @FXML private Label userBadge;
    @FXML private Label errorBanner;
    @FXML private HBox loadingBox;

    @FXML private Label balanceLabel;
    @FXML private Label accountNumberLabel;
    @FXML private Label accountStatusBadge;
    @FXML private Label riskScoreLabel;
    @FXML private Label riskLevelBadge;

    // Simulated Transfer Controls
    @FXML private TextField recipientAccountField;
    @FXML private TextField transferAmountField;
    @FXML private TextField transferDescriptionField;
    @FXML private Label transferStatusBanner;
    @FXML private Button btnSendTransfer;
    @FXML private ProgressIndicator transferProgressIndicator;
    private final TransferService transferService = new TransferService();

    // Transactions Table
    @FXML private TableView<Transaction> transactionTable;
    @FXML private TableColumn<Transaction, String> colTxId;
    @FXML private TableColumn<Transaction, String> colTxTime;
    @FXML private TableColumn<Transaction, String> colTxDirection;
    @FXML private TableColumn<Transaction, String> colTxCounterparty;
    @FXML private TableColumn<Transaction, String> colTxAmount;
    @FXML private TableColumn<Transaction, String> colTxChannel;
    @FXML private TableColumn<Transaction, String> colTxScore;
    @FXML private TableColumn<Transaction, String> colTxLevel;
    @FXML private TableColumn<Transaction, String> colTxStatus;

    // Notifications Table
    @FXML private TableView<Notification> notificationTable;
    @FXML private TableColumn<Notification, String> colNotifType;
    @FXML private TableColumn<Notification, String> colNotifTitle;
    @FXML private TableColumn<Notification, String> colNotifMessage;
    @FXML private TableColumn<Notification, String> colNotifTime;
    @FXML private TableColumn<Notification, String> colNotifStatus;

    private ViewManager viewManager;
    private UserSession session;
    private Account customerAccount;

    private final AccountDAO accountDAO = new AccountDAO();
    private final TransactionDAO transactionDAO = new TransactionDAO();
    private final NotificationDAO notificationDAO = new NotificationDAO();

    public void init(ViewManager viewManager, UserSession session) {
        this.viewManager = viewManager;
        this.session = session;

        RoleGuard.requireRole(session, UserRole.USER);

        welcomeLabel.setText("Welcome back, " + session.getFullName() + " (" + session.getEmail() + ")");
        userBadge.setText(session.getRole().name());

        setupTransactionTable();
        setupNotificationTable();

        loadDashboardData();
    }

    private void setupTransactionTable() {
        if (transactionTable != null) {
            transactionTable.setFixedCellSize(38.0);
        }
        colTxId.setCellValueFactory(d -> new SimpleStringProperty(String.valueOf(d.getValue().getTransactionId())));
        colTxTime.setCellValueFactory(d -> new SimpleStringProperty(
                d.getValue().getTransactionTimestamp() != null ? TIME_FORMAT.format(d.getValue().getTransactionTimestamp()) : "—"
        ));
        colTxDirection.setCellValueFactory(d -> {
            boolean isDebit = customerAccount != null && customerAccount.getAccountId().equals(d.getValue().getSenderAccountId());
            return new SimpleStringProperty(isDebit ? "Sent (Debit)" : "Received (Credit)");
        });
        colTxCounterparty.setCellValueFactory(d -> {
            boolean isDebit = customerAccount != null && customerAccount.getAccountId().equals(d.getValue().getSenderAccountId());
            Long otherAcct = isDebit ? d.getValue().getRecipientAccountId() : d.getValue().getSenderAccountId();
            return new SimpleStringProperty("Account #" + otherAcct);
        });
        colTxAmount.setCellValueFactory(d -> new SimpleStringProperty(
                d.getValue().getAmount() != null ? CURRENCY_FORMAT.format(d.getValue().getAmount()) : "—"
        ));
        colTxChannel.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getChannel().name()));
        colTxScore.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getCurrentRiskScore() + " / 100"));
        colTxLevel.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getCurrentRiskLevel().name()));
        colTxStatus.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getReviewStatus().name()));

        // Style the risk level badge column with vertical centering
        colTxLevel.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(String levelStr, boolean empty) {
                super.updateItem(levelStr, empty);
                if (empty || levelStr == null) {
                    setText(null);
                    setGraphic(null);
                } else {
                    Label badge = new Label(levelStr);
                    badge.setAlignment(javafx.geometry.Pos.CENTER);
                    RiskLevel level = RiskLevel.fromString(levelStr);
                    if (level == RiskLevel.LOW) {
                        badge.getStyleClass().add("badge-low-risk");
                    } else if (level == RiskLevel.MEDIUM) {
                        badge.getStyleClass().add("badge-medium-risk");
                    } else {
                        badge.getStyleClass().add("badge-high-risk");
                    }
                    setGraphic(badge);
                    setText(null);
                    setAlignment(javafx.geometry.Pos.CENTER_LEFT);
                }
            }
        });
    }

    private void setupNotificationTable() {
        if (notificationTable != null) {
            notificationTable.setFixedCellSize(38.0);
        }
        colNotifType.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getNotificationType().name()));
        colNotifTitle.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getTitle()));
        colNotifMessage.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getMessage()));
        colNotifTime.setCellValueFactory(d -> new SimpleStringProperty(
                d.getValue().getCreatedAt() != null ? TIME_FORMAT.format(d.getValue().getCreatedAt()) : "—"
        ));
        colNotifStatus.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().isRead() ? "Read" : "Unread"));
    }

    @FXML
    public void loadDashboardData() {
        hideError();
        setLoading(true);

        viewManager.executeAsync(() -> {
            // 1. Fetch Account
            Optional<Account> optAccount = accountDAO.findByUserId(session.getUserId());
            if (optAccount.isEmpty()) {
                throw new IllegalStateException("No banking account provisioned for user " + session.getUserId());
            }

            Account account = optAccount.get();
            // Strict ownership verification:
            RoleGuard.checkCustomerDataIsolation(session, account.getUserId());

            // 2. Fetch Customer Transactions
            List<Transaction> transactions = transactionDAO.findByAccountId(account.getAccountId(), 50);

            // 3. Fetch Customer Notifications
            List<Notification> notifications = notificationDAO.findByUserId(session.getUserId(), 20);

            return new DashboardData(account, transactions, notifications);
        }, this::onDataLoaded, this::onDataError);
    }

    private void onDataLoaded(DashboardData data) {
        setLoading(false);
        this.customerAccount = data.account;

        // Populate Account Cards
        balanceLabel.setText(CURRENCY_FORMAT.format(data.account.getBalance()));
        accountNumberLabel.setText(maskAccountNumber(data.account.getAccountNumber()));
        accountStatusBadge.setText(data.account.getStatus().name());

        riskScoreLabel.setText(data.account.getAccountRiskScore() + " / 100");
        updateRiskBadge(data.account.getAccountRiskLevel());

        // Populate Tables
        transactionTable.setItems(FXCollections.observableArrayList(data.transactions));
        notificationTable.setItems(FXCollections.observableArrayList(data.notifications));
    }

    private void onDataError(Throwable t) {
        setLoading(false);
        logger.warn("Failed to load customer dashboard data: {}", t.getMessage());
        showError("Database offline or query failed: " + t.getMessage());
    }

    private void updateRiskBadge(RiskLevel level) {
        riskLevelBadge.setText(level.name() + " RISK");
        riskLevelBadge.getStyleClass().removeAll("badge-low-risk", "badge-medium-risk", "badge-high-risk");
        if (level == RiskLevel.LOW) {
            riskLevelBadge.getStyleClass().add("badge-low-risk");
        } else if (level == RiskLevel.MEDIUM) {
            riskLevelBadge.getStyleClass().add("badge-medium-risk");
        } else {
            riskLevelBadge.getStyleClass().add("badge-high-risk");
        }
    }

    private String maskAccountNumber(String fullNumber) {
        if (fullNumber == null || fullNumber.length() < 10) {
            return fullNumber;
        }
        return fullNumber.substring(0, 8) + "••••" + fullNumber.substring(fullNumber.length() - 4);
    }

    @FXML
    private void handleLogout() {
        if (viewManager != null) {
            viewManager.logout();
        }
    }

    private void setLoading(boolean loading) {
        loadingBox.setVisible(loading);
        loadingBox.setManaged(loading);
    }

    private void showError(String message) {
        errorBanner.setText(message);
        errorBanner.setVisible(true);
        errorBanner.setManaged(true);
    }

    private void hideError() {
        errorBanner.setText("");
        errorBanner.setVisible(false);
        errorBanner.setManaged(false);
    }

    @FXML
    private void handleSendTransfer() {
        hideTransferBanner();

        if (customerAccount == null) {
            showTransferError("Customer account details are not loaded yet.");
            return;
        }

        String recipient = recipientAccountField.getText() != null ? recipientAccountField.getText().trim() : "";
        String amountStr = transferAmountField.getText() != null ? transferAmountField.getText().trim() : "";
        String description = transferDescriptionField.getText() != null ? transferDescriptionField.getText().trim() : "";

        if (recipient.isEmpty()) {
            showTransferError("Please enter a recipient account number.");
            return;
        }

        if (amountStr.isEmpty()) {
            showTransferError("Please enter a transfer amount.");
            return;
        }

        BigDecimal amount;
        try {
            amount = new BigDecimal(amountStr);
        } catch (NumberFormatException e) {
            showTransferError("Invalid amount format. Please enter a valid number (e.g. 5000.00).");
            return;
        }

        if (amount.compareTo(BigDecimal.ZERO) <= 0) {
            showTransferError("Transfer amount must be strictly greater than zero.");
            return;
        }

        if (amount.scale() > 2) {
            showTransferError("Transfer amount cannot exceed 2 decimal places (paise precision).");
            return;
        }

        if (customerAccount.getBalance() != null && customerAccount.getBalance().compareTo(amount) < 0) {
            showTransferError(String.format("Insufficient balance. Available: ₹%s, requested: ₹%s",
                    customerAccount.getBalance().toPlainString(), amount.toPlainString()));
            return;
        }

        TransferRequest request = new TransferRequest(
                session.getUserId(),
                customerAccount.getAccountId(),
                recipient,
                amount,
                description
        );

        setTransferLoading(true);

        viewManager.executeAsync(
                () -> transferService.executeTransfer(request),
                this::onTransferSuccess,
                this::onTransferError
        );
    }

    private void onTransferSuccess(TransferResult result) {
        setTransferLoading(false);
        showTransferSuccess(result.getMessage());
        recipientAccountField.clear();
        transferAmountField.clear();
        transferDescriptionField.clear();

        // Refresh account balance, transaction history, and notifications
        loadDashboardData();
    }

    private void onTransferError(Throwable t) {
        setTransferLoading(false);

        // Check if transaction was committed before error occurred
        TransferPostCommitException postCommitEx = findPostCommitException(t);
        if (postCommitEx != null) {
            // Transaction was permanently committed in the database!
            // Clear input fields to avoid duplicate submissions
            recipientAccountField.clear();
            transferAmountField.clear();
            transferDescriptionField.clear();

            // Refresh account balance, transaction history, and notifications to show committed data
            loadDashboardData();

            String msg = "⚠️ " + postCommitEx.getMessage();
            showTransferWarning(msg);
            logger.warn("Transfer succeeded in database but post-commit notification encountered error: {}", msg);
        } else {
            String msg = t.getMessage();
            if (msg == null || msg.isBlank()) {
                msg = "An error occurred during transfer processing.";
            }
            showTransferError(msg);
        }
    }

    private TransferPostCommitException findPostCommitException(Throwable t) {
        Throwable curr = t;
        while (curr != null) {
            if (curr instanceof TransferPostCommitException) {
                return (TransferPostCommitException) curr;
            }
            curr = curr.getCause();
        }
        return null;
    }

    @FXML
    private void handleClearTransferForm() {
        recipientAccountField.clear();
        transferAmountField.clear();
        transferDescriptionField.clear();
        hideTransferBanner();
    }

    private void setTransferLoading(boolean loading) {
        btnSendTransfer.setDisable(loading);
        recipientAccountField.setDisable(loading);
        transferAmountField.setDisable(loading);
        transferDescriptionField.setDisable(loading);
        transferProgressIndicator.setVisible(loading);
        transferProgressIndicator.setManaged(loading);
    }

    private void showTransferSuccess(String message) {
        transferStatusBanner.setText(message);
        transferStatusBanner.getStyleClass().removeAll("alert-error", "alert-success", "alert-warning");
        transferStatusBanner.getStyleClass().add("alert-success");
        transferStatusBanner.setVisible(true);
        transferStatusBanner.setManaged(true);
    }

    private void showTransferWarning(String message) {
        transferStatusBanner.setText(message);
        transferStatusBanner.getStyleClass().removeAll("alert-error", "alert-success", "alert-warning");
        transferStatusBanner.getStyleClass().add("alert-warning");
        transferStatusBanner.setVisible(true);
        transferStatusBanner.setManaged(true);
    }

    private void showTransferError(String message) {
        transferStatusBanner.setText(message);
        transferStatusBanner.getStyleClass().removeAll("alert-error", "alert-success", "alert-warning");
        transferStatusBanner.getStyleClass().add("alert-error");
        transferStatusBanner.setVisible(true);
        transferStatusBanner.setManaged(true);
    }

    private void hideTransferBanner() {
        transferStatusBanner.setText("");
        transferStatusBanner.setVisible(false);
        transferStatusBanner.setManaged(false);
    }

    private static class DashboardData {
        final Account account;
        final List<Transaction> transactions;
        final List<Notification> notifications;

        DashboardData(Account account, List<Transaction> transactions, List<Notification> notifications) {
            this.account = account;
            this.transactions = transactions;
            this.notifications = notifications;
        }
    }
}

