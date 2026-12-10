package com.frauddetection.service.ai;

/**
 * Exception thrown when the Gemini AI API returns an HTTP error or communication failure.
 * Captures HTTP status code, API error status string, and sanitized error message.
 * Ensures no sensitive credentials or transaction details are leaked.
 */
public class GeminiApiException extends RuntimeException {

    private final int statusCode;
    private final String errorStatus;

    public GeminiApiException(int statusCode, String message) {
        this(statusCode, null, message);
    }

    public GeminiApiException(int statusCode, String errorStatus, String message) {
        super(message);
        this.statusCode = statusCode;
        this.errorStatus = errorStatus;
    }

    public int getStatusCode() {
        return statusCode;
    }

    public String getErrorStatus() {
        return errorStatus;
    }
}

