package com.frauddetection.model;

import java.time.Instant;
import java.util.Objects;

/**
 * Represents a forensic AI investigation interaction mapping to 'ai_chat_history'.
 * Restricted to administrators conducting forensic fraud investigations.
 */
public class AiChatHistory {

    private Long chatId;
    private String adminId;
    private Long transactionId;
    private Long alertId;
    private String prompt;
    private String response;
    private Instant createdAt;

    public AiChatHistory() {
    }

    public AiChatHistory(Long chatId, String adminId, Long transactionId, 
                         Long alertId, String prompt, String response, Instant createdAt) {
        this.chatId = chatId;
        this.adminId = adminId;
        this.transactionId = transactionId;
        this.alertId = alertId;
        this.prompt = prompt;
        this.response = response;
        this.createdAt = createdAt;
    }

    public Long getChatId() {
        return chatId;
    }

    public void setChatId(Long chatId) {
        this.chatId = chatId;
    }

    public String getAdminId() {
        return adminId;
    }

    public void setAdminId(String adminId) {
        this.adminId = adminId;
    }

    public Long getTransactionId() {
        return transactionId;
    }

    public void setTransactionId(Long transactionId) {
        this.transactionId = transactionId;
    }

    public Long getAlertId() {
        return alertId;
    }

    public void setAlertId(Long alertId) {
        this.alertId = alertId;
    }

    public String getPrompt() {
        return prompt;
    }

    public void setPrompt(String prompt) {
        this.prompt = prompt;
    }

    public String getResponse() {
        return response;
    }

    public void setResponse(String response) {
        this.response = response;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof AiChatHistory that)) return false;
        return Objects.equals(chatId, that.chatId);
    }

    @Override
    public int hashCode() {
        return Objects.hashCode(chatId);
    }

    @Override
    public String toString() {
        return "AiChatHistory{" +
                "chatId=" + chatId +
                ", adminId='" + adminId + '\'' +
                ", transactionId=" + transactionId +
                ", alertId=" + alertId +
                ", prompt='" + prompt + '\'' +
                ", createdAt=" + createdAt +
                '}';
    }
}

