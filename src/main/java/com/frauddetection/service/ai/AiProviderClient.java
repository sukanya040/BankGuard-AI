package com.frauddetection.service.ai;

/**
 * Clean abstraction for external AI advisory engines (e.g., Google Gemini).
 * Allows secure configuration via environment variables without hardcoded secrets.
 */
public interface AiProviderClient {

    /**
     * Checks if the AI provider client has been properly configured with valid API credentials.
     *
     * @return true if an API key/provider is active, false otherwise
     */
    boolean isConfigured();

    /**
     * Returns the name of the active AI provider (e.g. "Google Gemini", "Unconfigured Provider").
     */
    String getProviderName();

    /**
     * Generates an advisory response using the configured AI engine.
     *
     * @param systemPrompt grounded facts and forensic guidelines
     * @param userPrompt the investigator's question
     * @return the generated response text
     * @throws Exception if an error occurs during API communication
     */
    String generateResponse(String systemPrompt, String userPrompt) throws Exception;
}

