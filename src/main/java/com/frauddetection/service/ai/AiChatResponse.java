package com.frauddetection.service.ai;

import java.time.Instant;

/**
 * Encapsulates an AI investigation dialogue exchange.
 */
public class AiChatResponse {

    private final Long chatId;
    private final Long transactionId;
    private final String adminId;
    private final String prompt;
    private final String response;
    private final boolean aiConfigured;
    private final String provider;
    private final Instant createdAt;

    public AiChatResponse(Long chatId, Long transactionId, String adminId, String prompt,
                          String response, boolean aiConfigured, Instant createdAt) {
        this(chatId, transactionId, adminId, prompt, response, aiConfigured,
                aiConfigured ? "AI Engine" : "UNCONFIGURED", createdAt);
    }

    public AiChatResponse(Long chatId, Long transactionId, String adminId, String prompt,
                          String response, boolean aiConfigured, String provider, Instant createdAt) {
        this.chatId = chatId;
        this.transactionId = transactionId;
        this.adminId = adminId;
        this.prompt = prompt;
        this.response = response;
        this.aiConfigured = aiConfigured;
        this.provider = provider != null ? provider : (aiConfigured ? "AI Engine" : "UNCONFIGURED");
        this.createdAt = createdAt != null ? createdAt : Instant.now();
    }

    public Long getChatId() {
        return chatId;
    }

    public Long getTransactionId() {
        return transactionId;
    }

    public String getAdminId() {
        return adminId;
    }

    public String getPrompt() {
        return prompt;
    }

    public String getResponse() {
        return response;
    }

    public boolean isAiConfigured() {
        return aiConfigured;
    }

    public String getProvider() {
        return provider;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    @Override
    public String toString() {
        return "AiChatResponse{" +
                "chatId=" + chatId +
                ", transactionId=" + transactionId +
                ", adminId='" + adminId + '\'' +
                ", aiConfigured=" + aiConfigured +
                ", provider='" + provider + '\'' +
                ", createdAt=" + createdAt +
                '}';
    }
}
