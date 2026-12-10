package com.frauddetection.test;

import com.frauddetection.config.AppConfig;
import com.frauddetection.config.DatabaseConfig;

import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

/**
 * Standalone verification utility to test MySQL database connectivity
 * via the shared HikariCP connection pool.
 *
 * Verifies:
 * 1. Connection acquisition from pool.
 * 2. JDBC isValid() check.
 * 3. Connected database catalog ('transaction_fraud_db').
 * 4. MySQL server engine version.
 */
public class DatabaseConnectionTest {

    public static void main(String[] args) {
        boolean success = false;
        try {
            System.out.println("================================================================================");
            System.out.println("   AI FRAUD DETECTION SYSTEM: MYSQL CONNECTION & POOL VERIFIER");
            System.out.println("================================================================================");

            String host = AppConfig.getMysqlHost();
            int port = AppConfig.getMysqlPort();
            String database = AppConfig.getMysqlDatabase();
            String username = AppConfig.getMysqlUsername();
            String password = AppConfig.getMysqlPassword();
            String jdbcUrl = AppConfig.getJdbcUrl();

            System.out.println("[CONFIG CHECK]");
            System.out.println("  Host        : " + host);
            System.out.println("  Port        : " + port);
            System.out.println("  Database    : " + database);
            System.out.println("  Username    : " + username);
            System.out.println("  Password    : " + (password != null && !password.isBlank() ? "****** (Set)" : "NOT SET / EMPTY"));
            System.out.println("  JDBC URL    : " + DatabaseConfig.sanitizeUrl(jdbcUrl));
            System.out.println();

            System.out.println("[CONNECTIVITY TEST] Attempting connection via HikariCP pool...");

            try (Connection conn = DatabaseConfig.getConnection()) {
                // 1. Connection Validation Check
                boolean isValid = conn.isValid(5);
                if (!isValid) {
                    System.err.println("  -> FAILURE: Connection was acquired from pool, but failed isValid() validation.");
                } else {
                    System.out.println("  -> SUCCESS: Connection acquired and validated via HikariCP pool!");

                    // 2. Database Catalog Verification
                    String activeCatalog = conn.getCatalog();
                    System.out.println("  -> Active Catalog: " + activeCatalog);
                    if ("transaction_fraud_db".equalsIgnoreCase(activeCatalog)) {
                        System.out.println("  -> [PASS] Target database 'transaction_fraud_db' is active.");

                        // 3. MySQL Server Engine Version Retrieval
                        DatabaseMetaData metaData = conn.getMetaData();
                        String productName = metaData.getDatabaseProductName();
                        String productVersion = metaData.getDatabaseProductVersion();
                        System.out.println("  -> Database Engine: " + productName + " (Version: " + productVersion + ")");

                        // 4. Quick ping test query
                        try (Statement stmt = conn.createStatement();
                             ResultSet rs = stmt.executeQuery("SELECT 1 AS ping, CURRENT_TIMESTAMP(6) AS `server_time`, UTC_TIMESTAMP(6) AS `utc_time`")) {
                            if (rs.next()) {
                                System.out.println("  -> Ping Query     : OK (Ping=" + rs.getInt("ping") + ", UTC Time=" + rs.getString("utc_time") + ")");
                            }
                        }

                        System.out.println("================================================================================");
                        System.out.println(">>> MYSQL CONNECTION TEST PASSED: HikariCP pool & MySQL are ready! <<<");
                        System.out.println("================================================================================");
                        success = true;
                    } else {
                        System.err.println("  -> [FAIL] Active database is '" + activeCatalog + "' (expected 'transaction_fraud_db').");
                    }
                }
            } catch (Exception e) {
                System.err.println("\n[CONNECTION TEST NOTICE]");
                System.err.println("  Exception Type: " + e.getClass().getName());
                System.err.println("  Error Message : " + e.getMessage());
                System.err.println();

                String msg = e.getMessage() != null ? e.getMessage().toLowerCase() : "";

                // Provide targeted prerequisite diagnosis
                if (msg.contains("communications link failure") || msg.contains("connection refused")) {
                    System.err.println("[PREREQUISITE DIAGNOSIS]");
                    System.err.println("  MySQL service is not running or not reachable on " + host + ":" + port + ".");
                    System.err.println("  To resolve:");
                    System.err.println("    1. Verify MySQL 8.0 is running locally on port " + port + ".");
                    System.err.println("    2. If MySQL is hosted on a different host/port, set environment variables:");
                    System.err.println("       $env:MYSQL_HOST = \"<hostname>\"");
                    System.err.println("       $env:MYSQL_PORT = \"<port>\"");
                    System.err.println("       $env:MYSQL_DATABASE = \"transaction_fraud_db\"");
                    System.err.println("       $env:MYSQL_USERNAME = \"<username>\"");
                    System.err.println("       $env:MYSQL_PASSWORD = \"<password>\"");
                } else if (msg.contains("access denied")) {
                    System.err.println("[PREREQUISITE DIAGNOSIS]");
                    System.err.println("  Access denied for user '" + username + "'.");
                    System.err.println("  To resolve:");
                    System.err.println("    1. Provide valid MySQL credentials via environment variables:");
                    System.err.println("       $env:MYSQL_USERNAME = \"<your-mysql-user>\"");
                    System.err.println("       $env:MYSQL_PASSWORD = \"<your-mysql-password>\"");
                    System.err.println("    2. Ensure the user has been granted access to transaction_fraud_db.");
                } else if (msg.contains("unknown database")) {
                    System.err.println("[PREREQUISITE DIAGNOSIS]");
                    System.err.println("  Database '" + database + "' does not exist on the MySQL server yet.");
                    System.err.println("  To resolve:");
                    System.err.println("    Execute: CREATE DATABASE transaction_fraud_db; in MySQL.");
                } else {
                    System.err.println("[PREREQUISITE DIAGNOSIS]");
                    System.err.println("  Prerequisites for MySQL connection:");
                    System.err.println("    1. MySQL 8.0+ running at " + host + ":" + port);
                    System.err.println("    2. Target database: " + database);
                    System.err.println("    3. Configure MYSQL_USERNAME and MYSQL_PASSWORD environment variables.");
                }
                System.err.println("\n[RESULT] Connection test failed with diagnosis.");
            }
        } finally {
            DatabaseConfig.closePool();
            System.out.println("[POOL STATUS] HikariCP pool shut down successfully.");
        }

        if (!success) {
            System.exit(1);
        }
    }
}
