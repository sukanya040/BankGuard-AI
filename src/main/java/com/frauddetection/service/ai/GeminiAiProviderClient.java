package com.frauddetection.service.ai;

import com.frauddetection.config.AppConfig;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

/**
 * Google Gemini API Client implementation using standard Java 17 HttpClient and Gson.
 * Securely resolves credentials from environment variables (GEMINI_API_KEY or AI_API_KEY).
 * Connects to the v1beta generateContent REST endpoint using header-based authentication.
 * Never hardcodes secrets or reveals API keys in logs or exception messages.
 */
public class GeminiAiProviderClient implements AiProviderClient {

    private static final Logger logger = LoggerFactory.getLogger(GeminiAiProviderClient.class);

    public static final String DEFAULT_MODEL = "gemini-3.5-flash-lite";
    public static final String GEMINI_ENDPOINT_FORMAT =
            "https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent";

    /**
     * Transport interface to allow direct testing of HTTP exchange scenarios
     * (200 OK, 404 Not Found, 429 Rate Limit, 503 Unavailable) without live network calls.
     */
    @FunctionalInterface
    public interface HttpTransport {
        HttpResponse<String> send(HttpRequest request) throws Exception;
    }

    private final String apiKey;
    private final String model;
    private final HttpClient httpClient;
    private final HttpTransport transport;

    public GeminiAiProviderClient() {
        this(resolveApiKeyFromEnvironment(), resolveModelFromEnvironment(),
             HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build());
    }

    public GeminiAiProviderClient(String apiKey) {
        this(apiKey, resolveModelFromEnvironment(),
             HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build());
    }

    public GeminiAiProviderClient(String apiKey, String model) {
        this(apiKey, model,
             HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build());
    }

    public GeminiAiProviderClient(String apiKey, String model, HttpClient httpClient) {
        this.apiKey = (apiKey != null && !apiKey.trim().isEmpty()) ? apiKey.trim() : null;
        this.model = (model != null && !model.trim().isEmpty()) ? model.trim() : resolveModelFromEnvironment();
        this.httpClient = httpClient != null ? httpClient : HttpClient.newHttpClient();
        this.transport = null;
    }

    public GeminiAiProviderClient(String apiKey, String model, HttpTransport transport) {
        this.apiKey = (apiKey != null && !apiKey.trim().isEmpty()) ? apiKey.trim() : null;
        this.model = (model != null && !model.trim().isEmpty()) ? model.trim() : resolveModelFromEnvironment();
        this.transport = transport;
        this.httpClient = null;
    }

    public static String resolveApiKeyFromEnvironment() {
        String key = System.getenv("GEMINI_API_KEY");
        if (key == null || key.isBlank()) {
            key = System.getenv("AI_API_KEY");
        }
        if (key == null || key.isBlank()) {
            key = System.getProperty("gemini.api.key");
        }
        if (key == null || key.isBlank()) {
            try {
                key = AppConfig.get("ai.apiKey");
            } catch (Throwable ignored) {
                // Ignore configuration lookup errors during early initialization
            }
        }
        return (key != null && !key.isBlank()) ? key.trim() : null;
    }

    public static String resolveModelFromEnvironment() {
        String mod = System.getenv("GEMINI_MODEL");
        if (mod == null || mod.isBlank()) {
            mod = System.getenv("AI_MODEL");
        }
        if (mod == null || mod.isBlank()) {
            mod = System.getProperty("gemini.model");
        }
        if (mod == null || mod.isBlank()) {
            try {
                mod = AppConfig.get("ai.model", DEFAULT_MODEL);
            } catch (Throwable ignored) {
                mod = DEFAULT_MODEL;
            }
        }
        return (mod != null && !mod.isBlank()) ? mod.trim() : DEFAULT_MODEL;
    }

    @Override
    public boolean isConfigured() {
        return apiKey != null && !apiKey.isBlank();
    }

    @Override
    public String getProviderName() {
        return isConfigured() ? "Google Gemini (" + model + ")" : "Unconfigured AI Provider";
    }

    public String getModel() {
        return model;
    }

    public String getEndpoint() {
        return String.format(GEMINI_ENDPOINT_FORMAT, model);
    }

    @Override
    public String generateResponse(String systemPrompt, String userPrompt) throws Exception {
        if (!isConfigured()) {
            throw new IllegalStateException("Gemini API key is not configured. Set GEMINI_API_KEY or AI_API_KEY.");
        }

        String requestBody = buildRequestBody(systemPrompt, userPrompt);
        String endpoint = getEndpoint();

        // Pass API key exclusively via standard x-goog-api-key header; never in the URI query string
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(endpoint))
                .header("Content-Type", "application/json")
                .header("x-goog-api-key", apiKey)
                .timeout(Duration.ofSeconds(20))
                .POST(HttpRequest.BodyPublishers.ofString(requestBody))
                .build();

        logger.info("Dispatching grounded prompt to Gemini API endpoint: {} (model: {})", endpoint, model);

        HttpResponse<String> response;
        if (transport != null) {
            response = transport.send(request);
        } else {
            response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        }

        int statusCode = response != null ? response.statusCode() : 500;
        String responseBody = response != null ? response.body() : null;

        if (statusCode != 200) {
            ParsedError parsed = parseErrorBody(responseBody, statusCode);
            String sanitizedMsg = sanitize(parsed.message);
            String sanitizedStatus = sanitize(parsed.status);

            logger.warn("Gemini API request failed: HTTP {} ({}) - {}", statusCode, sanitizedStatus, sanitizedMsg);

            throw new GeminiApiException(
                    statusCode,
                    sanitizedStatus,
                    "Gemini API HTTP " + statusCode + (sanitizedStatus != null ? " (" + sanitizedStatus + ")" : "") + ": " + sanitizedMsg
            );
        }

        return extractCandidateText(responseBody);
    }

    private String buildRequestBody(String systemPrompt, String userPrompt) {
        JsonObject root = new JsonObject();

        if (systemPrompt != null && !systemPrompt.isBlank()) {
            JsonObject systemInstruction = new JsonObject();
            JsonArray sysParts = new JsonArray();
            JsonObject part = new JsonObject();
            part.addProperty("text", systemPrompt.trim());
            sysParts.add(part);
            systemInstruction.add("parts", sysParts);
            root.add("systemInstruction", systemInstruction);
        }

        JsonArray contents = new JsonArray();
        JsonObject contentObj = new JsonObject();
        JsonArray contentParts = new JsonArray();
        JsonObject userPart = new JsonObject();
        userPart.addProperty("text", userPrompt != null ? userPrompt.trim() : "");
        contentParts.add(userPart);
        contentObj.add("parts", contentParts);
        contents.add(contentObj);
        root.add("contents", contents);

        JsonObject genConfig = new JsonObject();
        genConfig.addProperty("temperature", 0.2);
        genConfig.addProperty("maxOutputTokens", 1024);
        root.add("generationConfig", genConfig);

        return root.toString();
    }

    private static class ParsedError {
        final String status;
        final String message;

        ParsedError(String status, String message) {
            this.status = status;
            this.message = message;
        }
    }

    private ParsedError parseErrorBody(String jsonBody, int statusCode) {
        String defaultStatus = switch (statusCode) {
            case 400 -> "INVALID_ARGUMENT";
            case 401, 403 -> "PERMISSION_DENIED";
            case 404 -> "NOT_FOUND";
            case 429 -> "RESOURCE_EXHAUSTED";
            case 500 -> "INTERNAL";
            case 503 -> "UNAVAILABLE";
            default -> "HTTP_" + statusCode;
        };

        if (jsonBody == null || jsonBody.isBlank()) {
            return new ParsedError(defaultStatus, "No error details received from provider.");
        }

        try {
            JsonObject root = JsonParser.parseString(jsonBody).getAsJsonObject();
            if (root.has("error")) {
                JsonObject err = root.getAsJsonObject("error");
                String status = err.has("status") ? err.get("status").getAsString() : defaultStatus;
                String message = err.has("message") ? err.get("message").getAsString() : null;
                if (message != null && !message.isBlank()) {
                    return new ParsedError(status, message);
                }
            }
        } catch (Exception ignored) {
            // Non-JSON response body
        }

        return new ParsedError(defaultStatus, "Remote server returned HTTP " + statusCode);
    }

    private String sanitize(String text) {
        if (text == null) return null;
        String sanitized = text;
        if (apiKey != null && !apiKey.isBlank()) {
            sanitized = sanitized.replace(apiKey, "[REDACTED_API_KEY]");
        }
        // Also redact any potential Google AI Studio key patterns
        sanitized = sanitized.replaceAll("AIza[0-9A-Za-z-_]{35}", "[REDACTED_API_KEY]");
        return sanitized.trim();
    }

    private static String extractCandidateText(String jsonBody) {
        if (jsonBody == null || jsonBody.isBlank()) {
            return "No response content received from AI provider.";
        }

        try {
            JsonObject root = JsonParser.parseString(jsonBody).getAsJsonObject();
            if (root.has("candidates")) {
                JsonArray candidates = root.getAsJsonArray("candidates");
                if (candidates != null && !candidates.isEmpty()) {
                    JsonObject firstCandidate = candidates.get(0).getAsJsonObject();
                    if (firstCandidate.has("content")) {
                        JsonObject content = firstCandidate.getAsJsonObject("content");
                        if (content.has("parts")) {
                            JsonArray parts = content.getAsJsonArray("parts");
                            StringBuilder sb = new StringBuilder();
                            for (JsonElement partElem : parts) {
                                if (partElem.isJsonObject()) {
                                    JsonObject partObj = partElem.getAsJsonObject();
                                    if (partObj.has("text")) {
                                        sb.append(partObj.get("text").getAsString());
                                    }
                                }
                            }
                            if (sb.length() > 0) {
                                return sb.toString().trim();
                            }
                        }
                    }
                    if (firstCandidate.has("finishReason")) {
                        String finishReason = firstCandidate.get("finishReason").getAsString();
                        if (!"STOP".equalsIgnoreCase(finishReason)) {
                            return "Investigation advisory generation concluded with reason: " + finishReason;
                        }
                    }
                }
            }
            if (root.has("error")) {
                JsonObject err = root.getAsJsonObject("error");
                String message = err.has("message") ? err.get("message").getAsString() : "Unknown API error";
                return "AI provider error: " + message;
            }
        } catch (Exception e) {
            logger.debug("Failed to parse response JSON via Gson: {}", e.getMessage());
        }

        return "No readable response text could be extracted from AI provider.";
    }
}
