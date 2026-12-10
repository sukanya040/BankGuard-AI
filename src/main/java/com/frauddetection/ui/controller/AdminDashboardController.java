package com.frauddetection.ui.controller;

import com.frauddetection.dao.AccountDAO;
import com.frauddetection.dao.FraudAlertDAO;
import com.frauddetection.dao.TransactionDAO;
import com.frauddetection.model.FraudAlert;
import com.frauddetection.model.Transaction;
import com.frauddetection.model.enums.AlertSeverity;
import com.frauddetection.model.enums.ReviewStatus;
import com.frauddetection.model.enums.RiskLevel;
import com.frauddetection.security.RoleGuard;
import com.frauddetection.security.UserSession;
import com.frauddetection.ui.ViewManager;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableRow;
import javafx.scene.control.TableView;
import javafx.scene.layout.HBox;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Optional;

/**
 * Controller for Administrator Dashboard.
 * Displays forensic metrics and elevated fraud alert queue.
 * Protected strictly by RoleGuard: only active ADMIN sessions can access.
 */
public class AdminDashboardController {

    private static final Logger logger = LoggerFactory.getLogger(AdminDashboardController.class);
    private static final DateTimeFormatter TIME_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
            .withZone(ZoneId.of("UTC"));

    @FXML private Label adminLabel;
    @FXML private Label errorBanner;
    @FXML private HBox loadingBox;

    // Summary Metric Labels
    @FXML private Label lblTotalAccounts;
    @FXML private Label lblTotalTransactions;
    @FXML private Label lblUnresolvedAlerts;
    @FXML private Label lblHighRiskTransactions;
    @FXML private Label lblUnderInvestigationCases;
    @FXML private Label lblConfirmedFraudCases;
    @FXML private Label lblConfirmedGenuineCases;

    // Fraud Alerts Table
    @FXML private CheckBox filterUnresolvedOnly;
    @FXML private Button investigateButton;
    @FXML private TableView<FraudAlert> alertsTable;
    @FXML private TableColumn<FraudAlert, String> colAlertId;
    @FXML private TableColumn<FraudAlert, String> colAlertTxId;
    @FXML private TableColumn<FraudAlert, String> colAlertSender;
    @FXML private TableColumn<FraudAlert, String> colAlertRecipient;
    @FXML private TableColumn<FraudAlert, String> colAlertAmount;
    @FXML private TableColumn<FraudAlert, String> colAlertScore;
    @FXML private TableColumn<FraudAlert, String> colAlertSeverity;
    @FXML private TableColumn<FraudAlert, String> colAlertReviewStatus;
    @FXML private TableColumn<FraudAlert, String> colAlertSummary;
    @FXML private TableColumn<FraudAlert, String> colAlertMessage;
    @FXML private TableColumn<FraudAlert, String> colAlertCreated;
    @FXML private TableColumn<FraudAlert, String> colAlertStatus;

    private ViewManager viewManager;
    private UserSession session;

    private final AccountDAO accountDAO = new AccountDAO();
    private final TransactionDAO transactionDAO = new TransactionDAO();
    private final FraudAlertDAO fraudAlertDAO = new FraudAlertDAO();

    public void init(ViewManager viewManager, UserSession session) {
        this.viewManager = viewManager;
        this.session = session;

        RoleGuard.requireAdmin(session);

        adminLabel.setText("Investigator: " + session.getFullName() + " (" + session.getEmail() + ")");

        setupAlertsTable();
        loadAdminData();
    }

    private void setupAlertsTable() {
        if (alertsTable != null) {
            alertsTable.setFixedCellSize(38.0);
        }
        if (colAlertId != null) colAlertId.setCellValueFactory(d -> new SimpleStringProperty(String.valueOf(d.getValue().getAlertId())));
        if (colAlertTxId != null) colAlertTxId.setCellValueFactory(d -> new SimpleStringProperty("TX #" + d.getValue().getTransactionId()));
        if (colAlertSeverity != null) colAlertSeverity.setCellValueFactory(d -> new SimpleStringProperty(
                d.getValue().getRiskLevel() != null ? d.getValue().getRiskLevel().name() : d.getValue().getSeverity().name()
        ));
        if (colAlertSummary != null) colAlertSummary.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getAlertSummary()));
        if (colAlertMessage != null) colAlertMessage.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getAlertMessage()));
        if (colAlertCreated != null) colAlertCreated.setCellValueFactory(d -> new SimpleStringProperty(
                d.getValue().getCreatedAt() != null ? TIME_FORMAT.format(d.getValue().getCreatedAt()) : "—"
        ));
        if (colAlertStatus != null) colAlertStatus.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().isResolved() ? "RESOLVED" : "ACTIVE UNRESOLVED"));

        if (colAlertSender != null) {
            colAlertSender.setCellValueFactory(d -> new SimpleStringProperty(
                    d.getValue().getSenderAccountNumber() != null ? d.getValue().getSenderAccountNumber() : "—"
            ));
        }
        if (colAlertRecipient != null) {
            colAlertRecipient.setCellValueFactory(d -> new SimpleStringProperty(
                    d.getValue().getRecipientAccountNumber() != null ? d.getValue().getRecipientAccountNumber() : "—"
            ));
        }
        if (colAlertAmount != null) {
            colAlertAmount.setCellValueFactory(d -> new SimpleStringProperty(
                    d.getValue().getAmount() != null ? "₹ " + d.getValue().getAmount().toPlainString() : "—"
            ));
        }
        if (colAlertScore != null) {
            colAlertScore.setCellValueFactory(d -> new SimpleStringProperty(
                    d.getValue().getRiskScore() != null ? d.getValue().getRiskScore() + " / 100" : "—"
            ));
        }
        if (colAlertReviewStatus != null) {
            colAlertReviewStatus.setCellValueFactory(d -> new SimpleStringProperty(
                    d.getValue().getReviewStatus() != null ? d.getValue().getReviewStatus().name() : "PENDING"
            ));
            colAlertReviewStatus.setCellFactory(col -> new TableCell<>() {
                @Override
                protected void updateItem(String statusStr, boolean empty) {
                    super.updateItem(statusStr, empty);
                    setAlignment(javafx.geometry.Pos.CENTER_LEFT);
                    if (empty || statusStr == null) {
                        setText(null);
                        setGraphic(null);
                    } else {
                        Label badge = new Label(statusStr);
                        switch (statusStr) {
                            case "CONFIRMED_GENUINE" -> badge.getStyleClass().add("badge-low-risk");
                            case "UNDER_INVESTIGATION", "ESCALATED" -> badge.getStyleClass().add("badge-medium-risk");
                            case "CONFIRMED_FRAUD" -> badge.getStyleClass().add("badge-high-risk");
                            default -> badge.getStyleClass().add("badge-status-pending");
                        }
                        setGraphic(badge);
                        setText(null);
                    }
                }
            });
        }

        // Risk Level colored badge
        if (colAlertSeverity != null) {
            colAlertSeverity.setCellFactory(col -> new TableCell<>() {
                @Override
                protected void updateItem(String levelStr, boolean empty) {
                    super.updateItem(levelStr, empty);
                    setAlignment(javafx.geometry.Pos.CENTER_LEFT);
                    if (empty || levelStr == null) {
                        setText(null);
                        setGraphic(null);
                    } else {
                        Label badge = new Label(levelStr);
                        badge.setAlignment(javafx.geometry.Pos.CENTER);
                        if ("LOW".equalsIgnoreCase(levelStr)) {
                            badge.getStyleClass().add("badge-low-risk");
                        } else if ("MEDIUM".equalsIgnoreCase(levelStr)) {
                            badge.getStyleClass().add("badge-medium-risk");
                        } else {
                            badge.getStyleClass().add("badge-high-risk");
                        }
                        setGraphic(badge);
                        setText(null);
                    }
                }
            });
        }

        // Enable investigate button on selection
        alertsTable.getSelectionModel().selectedItemProperty().addListener((obs, oldVal, newVal) -> {
            investigateButton.setDisable(newVal == null);
        });

        // Double click to investigate
        alertsTable.setRowFactory(tv -> {
            TableRow<FraudAlert> row = new TableRow<>();
            row.setOnMouseClicked(event -> {
                if (event.getClickCount() == 2 && !row.isEmpty()) {
                    handleInvestigate();
                }
            });
            return row;
        });
    }

    @FXML
    public void loadAdminData() {
        hideError();
        setLoading(true);

        boolean unresolvedOnly = filterUnresolvedOnly.isSelected();

        viewManager.executeAsync(() -> {
            int totalAccounts = accountDAO.countTotal();
            int totalTransactions = transactionDAO.countTotal();
            int unresolvedAlerts = fraudAlertDAO.countUnresolved();
            int highRiskTx = transactionDAO.countByRiskLevel(RiskLevel.HIGH);
            int underInvCases = transactionDAO.countByReviewStatus(ReviewStatus.UNDER_INVESTIGATION);
            int confirmedFraudCases = transactionDAO.countByReviewStatus(ReviewStatus.CONFIRMED_FRAUD);
            int confirmedGenuineCases = transactionDAO.countByReviewStatus(ReviewStatus.CONFIRMED_GENUINE);

            List<FraudAlert> alerts = fraudAlertDAO.findAllEnriched(unresolvedOnly, 100);

            return new AdminMetricsData(totalAccounts, totalTransactions, unresolvedAlerts,
                    highRiskTx, underInvCases, confirmedFraudCases, confirmedGenuineCases, alerts);
        }, this::onMetricsLoaded, this::onMetricsError);
    }

    private void onMetricsLoaded(AdminMetricsData data) {
        setLoading(false);

        if (lblTotalAccounts != null) lblTotalAccounts.setText(String.valueOf(data.totalAccounts));
        if (lblTotalTransactions != null) lblTotalTransactions.setText(String.valueOf(data.totalTransactions));
        if (lblUnresolvedAlerts != null) lblUnresolvedAlerts.setText(String.valueOf(data.unresolvedAlerts));
        if (lblHighRiskTransactions != null) lblHighRiskTransactions.setText(String.valueOf(data.highRiskTx));
        if (lblUnderInvestigationCases != null) lblUnderInvestigationCases.setText(String.valueOf(data.underInvCases));
        if (lblConfirmedFraudCases != null) lblConfirmedFraudCases.setText(String.valueOf(data.confirmedFraudCases));
        if (lblConfirmedGenuineCases != null) lblConfirmedGenuineCases.setText(String.valueOf(data.confirmedGenuineCases));

        alertsTable.setItems(FXCollections.observableArrayList(data.alerts));
    }

    private void onMetricsError(Throwable t) {
        setLoading(false);
        logger.warn("Failed to load admin dashboard metrics: {}", t.getMessage());
        showError("Database connection failed or query error: " + t.getMessage());
    }

    @FXML
    private void handleInvestigate() {
        FraudAlert selectedAlert = alertsTable.getSelectionModel().getSelectedItem();
        if (selectedAlert == null) {
            return;
        }

        setLoading(true);
        viewManager.executeAsync(() -> {
            Optional<Transaction> optTx = transactionDAO.findById(selectedAlert.getTransactionId());
            if (optTx.isEmpty()) {
                throw new IllegalStateException("Associated transaction #" + selectedAlert.getTransactionId() + " not found.");
            }
            return optTx.get();
        }, tx -> {
            setLoading(false);
            viewManager.showInvestigationView(tx);
        }, t -> {
            setLoading(false);
            showError("Unable to retrieve transaction details: " + t.getMessage());
        });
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

    private static class AdminMetricsData {
        final int totalAccounts;
        final int totalTransactions;
        final int unresolvedAlerts;
        final int highRiskTx;
        final int underInvCases;
        final int confirmedFraudCases;
        final int confirmedGenuineCases;
        final List<FraudAlert> alerts;

        AdminMetricsData(int totalAccounts, int totalTransactions, int unresolvedAlerts,
                         int highRiskTx, int underInvCases, int confirmedFraudCases,
                         int confirmedGenuineCases, List<FraudAlert> alerts) {
            this.totalAccounts = totalAccounts;
            this.totalTransactions = totalTransactions;
            this.unresolvedAlerts = unresolvedAlerts;
            this.highRiskTx = highRiskTx;
            this.underInvCases = underInvCases;
            this.confirmedFraudCases = confirmedFraudCases;
            this.confirmedGenuineCases = confirmedGenuineCases;
            this.alerts = alerts;
        }
    }
}

