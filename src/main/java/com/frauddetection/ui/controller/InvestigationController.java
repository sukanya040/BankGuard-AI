package com.frauddetection.ui.controller;

import com.frauddetection.dao.AccountDAO;
import com.frauddetection.dao.FraudAlertDAO;
import com.frauddetection.dao.InvestigationNoteDAO;
import com.frauddetection.dao.TransactionDAO;
import com.frauddetection.model.Account;
import com.frauddetection.model.AiChatHistory;
import com.frauddetection.model.FraudAlert;
import com.frauddetection.model.InvestigationNote;
import com.frauddetection.model.Transaction;
import com.frauddetection.model.enums.AlertSeverity;
import com.frauddetection.model.enums.ReviewDecision;
import com.frauddetection.model.enums.ReviewStatus;
import com.frauddetection.model.enums.RiskLevel;
import com.frauddetection.security.RoleGuard;
import com.frauddetection.security.UserSession;
import com.frauddetection.service.InvestigationResult;
import com.frauddetection.service.InvestigationService;
import com.frauddetection.service.ai.AiAssistantService;
import com.frauddetection.service.ai.AiChatResponse;
import com.frauddetection.ui.ViewManager;
import javafx.application.Platform;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.text.DecimalFormat;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

/**
 * Controller for the Administrative Forensic Investigation Dossier & AI Assistant Screen.
 * Provides deep forensic telemetry, counterparty profiles, relevant sender history,
 * official case determination recording, and the admin-only AI assistant chat interface.
 *
 * <p><b>Strict Security Invariants:</b>
 * <ul>
 *   <li>Only administrators with active sessions can access this screen or perform actions.</li>
 *   <li>When a transaction is marked CONFIRMED_GENUINE, only its current_risk_score is reset to 0
 *       and level to LOW. Initial risk and account risk are strictly immutable.</li>
 *   <li>The AI assistant operates purely as an advisory tool grounded in database facts and
 *       cannot alter risk scores, decisions, or database records.</li>
 * </ul>
 * </p>
 */
public class InvestigationController {

    private static final Logger logger = LoggerFactory.getLogger(InvestigationController.class);
    private static final DecimalFormat CURRENCY_FORMAT = new DecimalFormat("₹ #,##0.00");
    private static final DateTimeFormatter TIME_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
            .withZone(ZoneId.of("UTC"));

    // Top Navigation
    @FXML private Label dossierTitle;
    @FXML private Label reviewStatusBadge;

    // Feedback Banners
    @FXML private Label successBanner;
    @FXML private Label errorBanner;
    @FXML private HBox loadingBox;

    // Row 1: Transaction Details
    @FXML private Label lblTxId;
    @FXML private Label lblAmount;
    @FXML private Label lblTxTypeCurrency;
    @FXML private Label lblChannel;
    @FXML private Label lblTimestamp;

    // Row 1: Dual Risk Assessment
    @FXML private Label lblInitialScore;
    @FXML private Label badgeInitialLevel;
    @FXML private Label lblCurrentScore;
    @FXML private Label badgeCurrentLevel;
    @FXML private Label lblReviewStatusText;
    @FXML private Label lblReviewedBy;
    @FXML private Label lblReviewedAt;

    // Row 2: Sender Account Profile
    @FXML private Label lblSenderAccount;
    @FXML private Label lblSenderUserId;
    @FXML private Label lblSenderBalance;
    @FXML private Label lblSenderStatus;
    @FXML private Label lblSenderAccountRiskScore;
    @FXML private Label badgeSenderAccountRiskLevel;

    // Row 2: Recipient Account Profile
    @FXML private Label lblRecipientAccount;
    @FXML private Label lblRecipientUserId;
    @FXML private Label lblRecipientBalance;
    @FXML private Label lblRecipientStatus;

    // Row 3: Heuristic Rules & Triggered Fraud Alert
    @FXML private TextArea flaggedRulesText;
    @FXML private Label alertSeverityBadge;
    @FXML private Label alertStatusText;
    @FXML private Label alertSummaryLabel;
    @FXML private Label alertMessageLabel;
    @FXML private Label alertResolutionLabel;

    // Row 4: Relevant Sender Transaction History
    @FXML private TableView<Transaction> senderHistoryTable;
    @FXML private TableColumn<Transaction, String> colHistTxId;
    @FXML private TableColumn<Transaction, String> colHistTime;
    @FXML private TableColumn<Transaction, String> colHistRecipient;
    @FXML private TableColumn<Transaction, String> colHistAmount;
    @FXML private TableColumn<Transaction, String> colHistChannel;
    @FXML private TableColumn<Transaction, String> colHistScore;
    @FXML private TableColumn<Transaction, String> colHistLevel;
    @FXML private TableColumn<Transaction, String> colHistStatus;

    // Row 5: Official Decision Recording Panel
    @FXML private ComboBox<ReviewDecision> decisionComboBox;
    @FXML private TextArea decisionNotesText;
    @FXML private Button btnRecordDecision;
    @FXML private Label decisionFeedbackLabel;

    // Row 6: Admin-Only Forensic AI Assistant
    @FXML private Button btnAiClear;
    @FXML private ScrollPane aiChatScrollPane;
    @FXML private VBox aiChatBox;
    @FXML private HBox aiLoadingBox;
    @FXML private TextField aiPromptInput;
    @FXML private Button btnAiSend;

    // Row 7: Append-Only Notes Table
    @FXML private TableView<InvestigationNote> notesTable;
    @FXML private TableColumn<InvestigationNote, String> colNoteId;
    @FXML private TableColumn<InvestigationNote, String> colNoteTime;
    @FXML private TableColumn<InvestigationNote, String> colNoteAdmin;
    @FXML private TableColumn<InvestigationNote, String> colNoteDecision;
    @FXML private TableColumn<InvestigationNote, String> colNoteScoreChange;
    @FXML private TableColumn<InvestigationNote, String> colNoteContent;

    // State & Dependencies
    private ViewManager viewManager;
    private UserSession session;
    private Transaction transaction;

    private final InvestigationService investigationService;
    private final AiAssistantService aiAssistantService;
    private final TransactionDAO transactionDAO;
    private final AccountDAO accountDAO;
    private final FraudAlertDAO fraudAlertDAO;
    private final InvestigationNoteDAO investigationNoteDAO;

    public InvestigationController() {
        this(new InvestigationService(), new AiAssistantService(), new TransactionDAO(),
             new AccountDAO(), new FraudAlertDAO(), new InvestigationNoteDAO());
    }

    public InvestigationController(InvestigationService investigationService,
                                   AiAssistantService aiAssistantService,
                                   TransactionDAO transactionDAO,
                                   AccountDAO accountDAO,
                                   FraudAlertDAO fraudAlertDAO,
                                   InvestigationNoteDAO investigationNoteDAO) {
        this.investigationService = investigationService;
        this.aiAssistantService = aiAssistantService;
        this.transactionDAO = transactionDAO;
        this.accountDAO = accountDAO;
        this.fraudAlertDAO = fraudAlertDAO;
        this.investigationNoteDAO = investigationNoteDAO;
    }

    public void init(ViewManager viewManager, UserSession session, Transaction transaction) {
        this.viewManager = viewManager;
        this.session = session;
        this.transaction = transaction;

        RoleGuard.requireAdmin(session);

        setupDecisionComboBox();
        bindTransactionDetails();
        setupTables();
        loadInvestigationTelemetry();
    }

    private void setupDecisionComboBox() {
        if (decisionComboBox != null) {
            decisionComboBox.setItems(FXCollections.observableArrayList(
                    ReviewDecision.UNDER_INVESTIGATION,
                    ReviewDecision.ESCALATED,
                    ReviewDecision.CONFIRMED_GENUINE,
                    ReviewDecision.CONFIRMED_FRAUD
            ));
        }
    }

    private void bindTransactionDetails() {
        if (transaction == null) {
            return;
        }

        if (dossierTitle != null) {
            dossierTitle.setText("Forensic Investigation Dossier — Transaction #" + transaction.getTransactionId());
        }

        if (lblTxId != null) lblTxId.setText(String.valueOf(transaction.getTransactionId()));
        if (lblAmount != null) lblAmount.setText(transaction.getAmount() != null ? CURRENCY_FORMAT.format(transaction.getAmount()) : "—");
        if (lblTxTypeCurrency != null) {
            lblTxTypeCurrency.setText((transaction.getTransactionType() != null ? transaction.getTransactionType() : "TRANSFER") +
                    " (" + (transaction.getCurrency() != null ? transaction.getCurrency() : "INR") + ")");
        }
        if (lblChannel != null) lblChannel.setText(transaction.getChannel() != null ? transaction.getChannel().name() : "ONLINE_BANKING");
        if (lblTimestamp != null) {
            lblTimestamp.setText(transaction.getTransactionTimestamp() != null ? TIME_FORMAT.format(transaction.getTransactionTimestamp()) : "—");
        }

        // Dual Risk Metrics: Immutable Initial vs Mutable Current
        if (lblInitialScore != null) lblInitialScore.setText(transaction.getInitialRiskScore() + " / 100");
        if (badgeInitialLevel != null) styleRiskBadge(badgeInitialLevel, transaction.getInitialRiskLevel());

        if (lblCurrentScore != null) lblCurrentScore.setText(transaction.getCurrentRiskScore() + " / 100");
        if (badgeCurrentLevel != null) styleRiskBadge(badgeCurrentLevel, transaction.getCurrentRiskLevel());

        if (lblReviewStatusText != null) lblReviewStatusText.setText(transaction.getReviewStatus().name());
        if (reviewStatusBadge != null) updateReviewStatusBadge(transaction.getReviewStatus());

        if (lblReviewedBy != null) {
            lblReviewedBy.setText(transaction.getReviewedBy() != null ? transaction.getReviewedBy() : "Not yet reviewed");
        }
        if (lblReviewedAt != null) {
            lblReviewedAt.setText(transaction.getReviewedAt() != null ? TIME_FORMAT.format(transaction.getReviewedAt()) : "—");
        }

        if (flaggedRulesText != null) {
            flaggedRulesText.setText(transaction.getFlaggedRules() != null && !transaction.getFlaggedRules().isBlank() ?
                    transaction.getFlaggedRules() : "[] (No heuristic detection rules triggered)");
        }
    }

    private void setupTables() {
        // Setup Notes Table
        if (notesTable != null) {
            notesTable.setFixedCellSize(38.0);
            if (colNoteId != null) {
                colNoteId.setCellValueFactory(d -> new SimpleStringProperty(String.valueOf(d.getValue().getNoteId())));
                colNoteTime.setCellValueFactory(d -> new SimpleStringProperty(
                        d.getValue().getCreatedAt() != null ? TIME_FORMAT.format(d.getValue().getCreatedAt()) : "—"
                ));
                colNoteAdmin.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getAdminId()));
                colNoteDecision.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getDecision().name()));
                colNoteScoreChange.setCellValueFactory(d -> new SimpleStringProperty(
                        d.getValue().getPreviousRiskScore() + " → " + d.getValue().getUpdatedRiskScore()
                ));
                colNoteContent.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getNotes()));
            }
        }

        // Setup Relevant Sender Transaction History Table
        if (senderHistoryTable != null) {
            senderHistoryTable.setFixedCellSize(38.0);
            if (colHistTxId != null) {
                colHistTxId.setCellValueFactory(d -> new SimpleStringProperty(String.valueOf(d.getValue().getTransactionId())));
                colHistTime.setCellValueFactory(d -> new SimpleStringProperty(
                        d.getValue().getTransactionTimestamp() != null ? TIME_FORMAT.format(d.getValue().getTransactionTimestamp()) : "—"
                ));
                colHistRecipient.setCellValueFactory(d -> new SimpleStringProperty("Account #" + d.getValue().getRecipientAccountId()));
                colHistAmount.setCellValueFactory(d -> new SimpleStringProperty(
                        d.getValue().getAmount() != null ? CURRENCY_FORMAT.format(d.getValue().getAmount()) : "—"
                ));
                colHistChannel.setCellValueFactory(d -> new SimpleStringProperty(
                        d.getValue().getChannel() != null ? d.getValue().getChannel().name() : "ONLINE_BANKING"
                ));
                colHistScore.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getCurrentRiskScore() + " / 100"));
                if (colHistLevel != null) {
                    colHistLevel.setCellValueFactory(d -> new SimpleStringProperty(
                            d.getValue().getCurrentRiskLevel() != null ? d.getValue().getCurrentRiskLevel().name() : "LOW"
                    ));
                    colHistLevel.setCellFactory(col -> new TableCell<>() {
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
                            }
                        }
                    });
                }
                colHistStatus.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getReviewStatus().name()));
                colHistStatus.setCellFactory(col -> new TableCell<>() {
                    @Override
                    protected void updateItem(String statusStr, boolean empty) {
                        super.updateItem(statusStr, empty);
                        setAlignment(javafx.geometry.Pos.CENTER_LEFT);
                        if (empty || statusStr == null) {
                            setText(null);
                            setGraphic(null);
                        } else {
                            Label badge = new Label(statusStr);
                            badge.setAlignment(javafx.geometry.Pos.CENTER);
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
        }
    }

    @FXML
    public void handleRefresh() {
        loadInvestigationTelemetry();
    }

    private void loadInvestigationTelemetry() {
        if (transaction == null) {
            return;
        }

        setLoading(true);
        hideBanners();

        java.util.concurrent.Callable<FullTelemetryData> task = () -> {
            Optional<Transaction> txOpt = transactionDAO.findById(transaction.getTransactionId());
            txOpt.ifPresent(updatedTx -> this.transaction = updatedTx);

            Optional<Account> senderOpt = accountDAO.findById(transaction.getSenderAccountId());
            Optional<Account> recipientOpt = accountDAO.findById(transaction.getRecipientAccountId());
            List<Transaction> senderHistory = transactionDAO.findBySenderAccountId(transaction.getSenderAccountId(), 10);
            List<FraudAlert> alerts = fraudAlertDAO.findByTransactionId(transaction.getTransactionId());
            FraudAlert alert = !alerts.isEmpty() ? alerts.get(0) : null;
            List<InvestigationNote> notes = investigationNoteDAO.findByTransactionId(transaction.getTransactionId());
            List<AiChatHistory> chatHistory = aiAssistantService.getChatHistory(session, transaction.getTransactionId());

            return new FullTelemetryData(senderOpt.orElse(null), recipientOpt.orElse(null),
                    senderHistory, alert, notes, chatHistory);
        };

        if (viewManager != null) {
            viewManager.executeAsync(task, this::populateTelemetryData, t -> {
                setLoading(false);
                logger.warn("Failed to load investigation telemetry: {}", t.getMessage());
                showError("Unable to load investigation records: " + t.getMessage());
            });
        } else {
            try {
                FullTelemetryData data = task.call();
                populateTelemetryData(data);
            } catch (Exception t) {
                setLoading(false);
                logger.warn("Failed to load investigation telemetry offline: {}", t.getMessage());
                showError("Unable to load investigation records: " + t.getMessage());
            }
        }
    }

    private void populateTelemetryData(FullTelemetryData data) {
        setLoading(false);
        bindTransactionDetails();

        // 1. Populate Sender Account Profile
        if (data.senderAccount != null) {
            if (lblSenderAccount != null) lblSenderAccount.setText(data.senderAccount.getAccountNumber());
            if (lblSenderUserId != null) lblSenderUserId.setText(data.senderAccount.getUserId());
            if (lblSenderBalance != null) lblSenderBalance.setText(CURRENCY_FORMAT.format(data.senderAccount.getBalance()));
            if (lblSenderStatus != null) lblSenderStatus.setText(data.senderAccount.getStatus().name());
            if (lblSenderAccountRiskScore != null) {
                lblSenderAccountRiskScore.setText(data.senderAccount.getAccountRiskScore() + " / 100");
            }
            if (badgeSenderAccountRiskLevel != null) {
                styleRiskBadge(badgeSenderAccountRiskLevel, data.senderAccount.getAccountRiskLevel());
            }
        } else {
            if (lblSenderAccount != null) lblSenderAccount.setText("Account #" + transaction.getSenderAccountId());
        }

        // 2. Populate Recipient Account Profile
        if (data.recipientAccount != null) {
            if (lblRecipientAccount != null) lblRecipientAccount.setText(data.recipientAccount.getAccountNumber());
            if (lblRecipientUserId != null) lblRecipientUserId.setText(data.recipientAccount.getUserId());
            if (lblRecipientBalance != null) lblRecipientBalance.setText(CURRENCY_FORMAT.format(data.recipientAccount.getBalance()));
            if (lblRecipientStatus != null) lblRecipientStatus.setText(data.recipientAccount.getStatus().name());
        } else {
            if (lblRecipientAccount != null) lblRecipientAccount.setText("Account #" + transaction.getRecipientAccountId());
        }

        // 3. Populate Sender History Table
        if (senderHistoryTable != null) {
            senderHistoryTable.setItems(FXCollections.observableArrayList(data.senderHistory != null ? data.senderHistory : Collections.emptyList()));
        }

        // 4. Populate Fraud Alert Details
        populateAlertDetails(data.alert);

        // 5. Populate Notes Table
        if (notesTable != null) {
            notesTable.setItems(FXCollections.observableArrayList(data.notes != null ? data.notes : Collections.emptyList()));
        }

        // 6. Populate AI Chat History
        renderAiDialogue(data.chatHistory);
    }

    private void populateAlertDetails(FraudAlert alert) {
        if (alertSeverityBadge == null) return;

        if (alert == null) {
            alertSeverityBadge.setText("NONE");
            alertSeverityBadge.getStyleClass().clear();
            alertSeverityBadge.getStyleClass().add("badge-low-risk");
            if (alertStatusText != null) alertStatusText.setText("No elevated fraud alerts triggered for this transaction");
            if (alertSummaryLabel != null) alertSummaryLabel.setText("Summary: Routine Transaction (Low Heuristic Score)");
            if (alertMessageLabel != null) alertMessageLabel.setText("Details: No anomaly threshold was breached.");
            if (alertResolutionLabel != null) {
                alertResolutionLabel.setVisible(false);
                alertResolutionLabel.setManaged(false);
            }
            return;
        }

        alertSeverityBadge.setText(alert.getSeverity().name() + " SEVERITY");
        alertSeverityBadge.getStyleClass().clear();
        if (alert.getSeverity() == AlertSeverity.HIGH) {
            alertSeverityBadge.getStyleClass().add("badge-high-risk");
        } else {
            alertSeverityBadge.getStyleClass().add("badge-medium-risk");
        }

        if (alertStatusText != null) {
            alertStatusText.setText(alert.isResolved() ? "Status: RESOLVED" : "Status: ACTIVE UNRESOLVED");
        }
        if (alertSummaryLabel != null) alertSummaryLabel.setText("Summary: " + alert.getAlertSummary());
        if (alertMessageLabel != null) alertMessageLabel.setText("Details: " + alert.getAlertMessage());

        if (alert.isResolved() && alertResolutionLabel != null) {
            alertResolutionLabel.setText("Resolution: " + alert.getResolutionNotes() +
                    " (Resolved by " + alert.getResolvedBy() + " at " +
                    (alert.getResolvedAt() != null ? TIME_FORMAT.format(alert.getResolvedAt()) : "") + ")");
            alertResolutionLabel.setVisible(true);
            alertResolutionLabel.setManaged(true);
        } else if (alertResolutionLabel != null) {
            alertResolutionLabel.setVisible(false);
            alertResolutionLabel.setManaged(false);
        }
    }

    // =========================================================================
    // Decision Recording Workflow
    // =========================================================================

    @FXML
    private void handleRecordDecision() {
        hideBanners();

        if (decisionComboBox == null || decisionComboBox.getValue() == null) {
            showError("Please select an official investigation decision.");
            return;
        }

        String notes = decisionNotesText != null ? decisionNotesText.getText() : null;
        if (notes == null || notes.trim().isEmpty()) {
            showError("Investigation notes are mandatory when recording an official case determination.");
            return;
        }

        ReviewDecision decision = decisionComboBox.getValue();
        setLoading(true);

        java.util.concurrent.Callable<InvestigationResult> task = () ->
                investigationService.recordDecision(session, transaction.getTransactionId(), decision, notes);

        if (viewManager != null) {
            viewManager.executeAsync(task, this::onDecisionRecorded, t -> {
                setLoading(false);
                logger.error("Failed to record decision: {}", t.getMessage(), t);
                showError("Decision recording failed: " + t.getMessage());
            });
        } else {
            try {
                InvestigationResult result = task.call();
                onDecisionRecorded(result);
            } catch (Exception t) {
                setLoading(false);
                logger.error("Failed to record decision offline: {}", t.getMessage(), t);
                showError("Decision recording failed: " + t.getMessage());
            }
        }
    }

    private void onDecisionRecorded(InvestigationResult result) {
        setLoading(false);

        // Update local transaction state
        transaction.setCurrentRiskScore(result.getUpdatedScore());
        transaction.setCurrentRiskLevel(result.getUpdatedLevel());
        transaction.setReviewStatus(ReviewStatus.valueOf(result.getDecision().name()));
        transaction.setReviewedBy(result.getAdminId());
        transaction.setReviewedAt(result.getTimestamp());

        // Refresh UI bindings
        bindTransactionDetails();

        if (decisionNotesText != null) {
            decisionNotesText.clear();
        }

        String msg = "Decision '" + result.getDecision().name() + "' successfully recorded. " +
                "Risk Score updated to " + result.getUpdatedScore() + " (" + result.getUpdatedLevel() + "). " +
                "Audit note appended to immutable ledger.";
        showSuccess(msg);

        // Reload telemetry to refresh notes table and alert resolution status
        loadInvestigationTelemetry();
    }

    // =========================================================================
    // Admin-Only Forensic AI Assistant Handlers
    // =========================================================================

    @FXML
    private void handleSendAiPrompt() {
        if (aiPromptInput == null) return;
        String prompt = aiPromptInput.getText();
        if (prompt == null || prompt.trim().isEmpty()) {
            return;
        }
        aiPromptInput.clear();
        executeAiPrompt(prompt.trim());
    }

    @FXML
    private void handleQuickPromptRisk() {
        executeAiPrompt("Analyze the risk breakdown for Transaction #" + transaction.getTransactionId() +
                " and explain the factors driving its current risk score of " + transaction.getCurrentRiskScore() + "/100.");
    }

    @FXML
    private void handleQuickPromptBaseline() {
        executeAiPrompt("Compare Transaction #" + transaction.getTransactionId() + " of ₹" + transaction.getAmount() +
                " against the sender account's 30-day historical spending baseline and transfer velocity.");
    }

    @FXML
    private void handleQuickPromptRules() {
        executeAiPrompt("Explain the heuristic fraud detection rules flagged on this transaction: " +
                (transaction.getFlaggedRules() != null ? transaction.getFlaggedRules() : "None") + ".");
    }

    @FXML
    private void handleQuickPromptChecklist() {
        executeAiPrompt("Provide a forensic investigation checklist and recommended verification steps for this case.");
    }

    private void executeAiPrompt(String prompt) {
        hideBanners();
        appendUserBubble(prompt);
        setAiLoading(true);

        java.util.concurrent.Callable<AiChatResponse> task = () ->
                aiAssistantService.askAssistant(session, transaction.getTransactionId(), prompt);

        if (viewManager != null) {
            viewManager.executeAsync(task, resp -> {
                setAiLoading(false);
                appendAiBubble(resp.getResponse());
            }, t -> {
                setAiLoading(false);
                logger.error("AI Assistant inquiry failed: {}", t.getMessage(), t);
                appendAiBubble("[ERROR] Unable to reach AI advisory service: " + t.getMessage());
            });
        } else {
            try {
                AiChatResponse resp = task.call();
                setAiLoading(false);
                appendAiBubble(resp.getResponse());
            } catch (Exception t) {
                setAiLoading(false);
                logger.error("AI Assistant inquiry failed offline: {}", t.getMessage(), t);
                appendAiBubble("[ERROR] Unable to reach AI advisory service: " + t.getMessage());
            }
        }
    }

    @FXML
    private void handleClearAiChat() {
        hideBanners();
        setAiLoading(true);

        java.util.concurrent.Callable<Void> task = () -> {
            aiAssistantService.clearChatHistory(session, transaction.getTransactionId());
            return null;
        };

        if (viewManager != null) {
            viewManager.executeAsync(task, v -> {
                setAiLoading(false);
                if (aiChatBox != null) {
                    aiChatBox.getChildren().clear();
                    Label clearedLabel = new Label("Conversation history has been cleared.");
                    clearedLabel.getStyleClass().add("text-muted");
                    aiChatBox.getChildren().add(clearedLabel);
                }
            }, t -> {
                setAiLoading(false);
                showError("Failed to clear chat history: " + t.getMessage());
            });
        } else {
            try {
                task.call();
                setAiLoading(false);
                if (aiChatBox != null) {
                    aiChatBox.getChildren().clear();
                    Label clearedLabel = new Label("Conversation history has been cleared.");
                    clearedLabel.getStyleClass().add("text-muted");
                    aiChatBox.getChildren().add(clearedLabel);
                }
            } catch (Exception t) {
                setAiLoading(false);
                showError("Failed to clear chat history: " + t.getMessage());
            }
        }
    }

    private void renderAiDialogue(List<AiChatHistory> history) {
        if (aiChatBox == null) return;
        aiChatBox.getChildren().clear();

        if (history == null || history.isEmpty()) {
            Label placeholder = new Label("No dialogue yet. Enter an inquiry or click a quick prompt above.");
            placeholder.getStyleClass().add("text-muted");
            aiChatBox.getChildren().add(placeholder);
            return;
        }

        for (AiChatHistory entry : history) {
            if (entry.getPrompt() != null && !entry.getPrompt().isBlank()) {
                appendUserBubble(entry.getPrompt());
            }
            if (entry.getResponse() != null && !entry.getResponse().isBlank()) {
                appendAiBubble(entry.getResponse());
            }
        }
    }

    private void appendUserBubble(String message) {
        if (aiChatBox == null) return;

        // If placeholder exists, remove it
        if (aiChatBox.getChildren().size() == 1 && aiChatBox.getChildren().get(0) instanceof Label) {
            Label first = (Label) aiChatBox.getChildren().get(0);
            if (first.getStyleClass().contains("text-muted")) {
                aiChatBox.getChildren().clear();
            }
        }

        VBox bubble = new VBox(4);
        bubble.getStyleClass().add("chat-bubble-user");

        Label author = new Label("Investigator (" + (session != null ? session.getFullName() : "Admin") + ")");
        author.setStyle("-fx-font-weight: bold; -fx-text-fill: #17365D; -fx-font-size: 11px;");

        Label content = new Label(message);
        content.setWrapText(true);
        content.setStyle("-fx-text-fill: #1E293B;");

        bubble.getChildren().addAll(author, content);
        aiChatBox.getChildren().add(bubble);
        scrollChatToBottom();
    }

    private void appendAiBubble(String response) {
        if (aiChatBox == null) return;

        VBox bubble = new VBox(6);
        bubble.getStyleClass().add("chat-bubble-ai");

        HBox header = new HBox(8);
        header.setAlignment(javafx.geometry.Pos.CENTER_LEFT);

        Label author = new Label("Forensic AI Advisory Assistant");
        author.setStyle("-fx-font-weight: bold; -fx-text-fill: #0F9D9A; -fx-font-size: 11px;");

        Label advisoryBadge = new Label("ADVISORY ONLY");
        advisoryBadge.getStyleClass().add("badge-status-pending");

        header.getChildren().addAll(author, advisoryBadge);

        Label content = new Label(response);
        content.setWrapText(true);
        content.setStyle("-fx-text-fill: #1E293B; -fx-font-family: 'Segoe UI', sans-serif;");

        bubble.getChildren().addAll(header, content);
        aiChatBox.getChildren().add(bubble);
        scrollChatToBottom();
    }

    private void scrollChatToBottom() {
        if (aiChatScrollPane != null) {
            Platform.runLater(() -> aiChatScrollPane.setVvalue(1.0));
        }
    }

    private void setAiLoading(boolean loading) {
        if (aiLoadingBox != null) {
            aiLoadingBox.setVisible(loading);
            aiLoadingBox.setManaged(loading);
        }
        if (btnAiSend != null) {
            btnAiSend.setDisable(loading);
        }
    }

    // =========================================================================
    // UI Helpers & Navigation
    // =========================================================================

    private void styleRiskBadge(Label badge, RiskLevel level) {
        badge.setText(level != null ? level.name() : "LOW");
        badge.getStyleClass().removeAll("badge-low-risk", "badge-medium-risk", "badge-high-risk");
        if (level == RiskLevel.LOW) {
            badge.getStyleClass().add("badge-low-risk");
        } else if (level == RiskLevel.MEDIUM) {
            badge.getStyleClass().add("badge-medium-risk");
        } else {
            badge.getStyleClass().add("badge-high-risk");
        }
    }

    private void updateReviewStatusBadge(ReviewStatus status) {
        reviewStatusBadge.setText(status.name());
        reviewStatusBadge.getStyleClass().clear();
        switch (status) {
            case CONFIRMED_GENUINE -> reviewStatusBadge.getStyleClass().add("badge-low-risk");
            case UNDER_INVESTIGATION, ESCALATED -> reviewStatusBadge.getStyleClass().add("badge-medium-risk");
            case CONFIRMED_FRAUD -> reviewStatusBadge.getStyleClass().add("badge-high-risk");
            default -> reviewStatusBadge.getStyleClass().add("badge-status-pending");
        }
    }

    @FXML
    private void handleBack() {
        if (viewManager != null) {
            viewManager.showAdminDashboard();
        }
    }

    private void setLoading(boolean loading) {
        if (loadingBox != null) {
            loadingBox.setVisible(loading);
            loadingBox.setManaged(loading);
        }
    }

    private void showSuccess(String message) {
        if (successBanner != null) {
            successBanner.setText(message);
            successBanner.setVisible(true);
            successBanner.setManaged(true);
        }
    }

    private void showError(String message) {
        if (errorBanner != null) {
            errorBanner.setText(message);
            errorBanner.setVisible(true);
            errorBanner.setManaged(true);
        }
    }

    private void hideBanners() {
        if (successBanner != null) {
            successBanner.setText("");
            successBanner.setVisible(false);
            successBanner.setManaged(false);
        }
        if (errorBanner != null) {
            errorBanner.setText("");
            errorBanner.setVisible(false);
            errorBanner.setManaged(false);
        }
    }

    private static class FullTelemetryData {
        final Account senderAccount;
        final Account recipientAccount;
        final List<Transaction> senderHistory;
        final FraudAlert alert;
        final List<InvestigationNote> notes;
        final List<AiChatHistory> chatHistory;

        FullTelemetryData(Account senderAccount, Account recipientAccount,
                          List<Transaction> senderHistory, FraudAlert alert,
                          List<InvestigationNote> notes, List<AiChatHistory> chatHistory) {
            this.senderAccount = senderAccount;
            this.recipientAccount = recipientAccount;
            this.senderHistory = senderHistory;
            this.alert = alert;
            this.notes = notes;
            this.chatHistory = chatHistory;
        }
    }
}
