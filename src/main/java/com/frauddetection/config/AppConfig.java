package com.frauddetection.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.InputStream;
import java.util.Properties;

/**
 * Centralized Configuration Manager.
 * Prioritizes System Environment Variables over application.properties
 * to prevent credentials and secrets from being committed or exposed.
 * Supports standard MySQL connection variables:
 *   MYSQL_HOST, MYSQL_PORT, MYSQL_DATABASE, MYSQL_USERNAME, MYSQL_PASSWORD
 */
public final class AppConfig {

    private static final Logger logger = LoggerFactory.getLogger(AppConfig.class);
    private static final Properties properties = new Properties();

    static {
        loadProperties();
    }

    private AppConfig() {
        // Utility class; prevent instantiation
    }

    private static void loadProperties() {
        try (InputStream in = AppConfig.class.getClassLoader().getResourceAsStream("application.properties")) {
            if (in != null) {
                properties.load(in);
                logger.info("Loaded application.properties from classpath.");
            } else {
                logger.warn("application.properties not found on classpath, relying purely on environment variables.");
            }
        } catch (Exception e) {
            logger.error("Failed to load application.properties: {}", e.getMessage(), e);
        }
    }

    /**
     * Resolves a configuration value with priority:
     * 1. System Environment Variable (e.g. MYSQL_HOST for mysql.host)
     * 2. Direct exact environment variable key
     * 3. JVM System Property (-Dmysql.host=...)
     * 4. application.properties file
     * 5. defaultValue fallback
     */
    public static String get(String key, String defaultValue) {
        // Convert property key e.g. "mysql.host" to env format "MYSQL_HOST"
        String envKey = key.toUpperCase().replace('.', '_');
        String envVal = System.getenv(envKey);
        if (envVal != null && !envVal.isBlank()) {
            return envVal.trim();
        }

        // Check exact env key if different
        envVal = System.getenv(key);
        if (envVal != null && !envVal.isBlank()) {
            return envVal.trim();
        }

        // Check Java System Properties (-D...)
        String sysProp = System.getProperty(key);
        if (sysProp != null && !sysProp.isBlank()) {
            return sysProp.trim();
        }

        // Check application.properties
        String propVal = properties.getProperty(key);
        if (propVal != null && !propVal.isBlank()) {
            return propVal.trim();
        }

        return defaultValue;
    }

    public static String get(String key) {
        return get(key, null);
    }

    public static int getInt(String key, int defaultValue) {
        String val = get(key, null);
        if (val == null) {
            return defaultValue;
        }
        try {
            return Integer.parseInt(val.trim());
        } catch (NumberFormatException e) {
            logger.warn("Invalid integer value for key '{}': '{}'. Using default: {}", key, val, defaultValue);
            return defaultValue;
        }
    }

    public static long getLong(String key, long defaultValue) {
        String val = get(key, null);
        if (val == null) {
            return defaultValue;
        }
        try {
            return Long.parseLong(val.trim());
        } catch (NumberFormatException e) {
            logger.warn("Invalid long value for key '{}': '{}'. Using default: {}", key, val, defaultValue);
            return defaultValue;
        }
    }

    // =========================================================================
    // MySQL Connection Helpers
    // =========================================================================

    public static String getMysqlHost() {
        return get("mysql.host", "localhost");
    }

    public static int getMysqlPort() {
        return getInt("mysql.port", 3306);
    }

    public static String getMysqlDatabase() {
        return get("mysql.database", "transaction_fraud_db");
    }

    public static String getMysqlUsername() {
        String user = get("mysql.username");
        if (user != null && !user.isBlank()) {
            return user;
        }
        String legacyUser = get("db.user");
        if (legacyUser != null && !legacyUser.isBlank() && !"postgres".equalsIgnoreCase(legacyUser)) {
            return legacyUser;
        }
        return "fraud_app_user";
    }

    public static String getMysqlPassword() {
        String pass = get("mysql.password");
        if (pass == null) {
            pass = get("db.password", "");
        }
        return pass;
    }

    /**
     * Constructs or resolves the JDBC connection URL for MySQL.
     * Enforces UTF-8 character encoding, UTC server timezone, and disabled SSL for local dev.
     */
    public static String getJdbcUrl() {
        // If an explicit db.url is provided and points to MySQL, use it
        String explicitUrl = get("db.url");
        if (explicitUrl != null && !explicitUrl.isBlank() && explicitUrl.startsWith("jdbc:mysql:")) {
            return explicitUrl;
        }
        return String.format(
            "jdbc:mysql://%s:%d/%s?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC&characterEncoding=UTF-8",
            getMysqlHost(), getMysqlPort(), getMysqlDatabase()
        );
    }
}
