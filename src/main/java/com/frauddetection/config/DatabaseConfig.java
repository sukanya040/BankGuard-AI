package com.frauddetection.config;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.sql.Connection;
import java.sql.SQLException;

/**
 * Manages the singleton HikariCP high-performance connection pool for MySQL 8.0+.
 * Dynamically resolves connection settings and credentials via AppConfig.
 * Never leaks database credentials in logs or error messages.
 */
public final class DatabaseConfig {

    private static final Logger logger = LoggerFactory.getLogger(DatabaseConfig.class);
    private static volatile HikariDataSource dataSource;

    private DatabaseConfig() {
        // Prevent instantiation
    }

    /**
     * Returns the singleton HikariDataSource instance, creating it thread-safely via double-checked locking.
     */
    public static HikariDataSource getDataSource() {
        if (dataSource == null) {
            synchronized (DatabaseConfig.class) {
                if (dataSource == null) {
                    dataSource = createDataSource();
                }
            }
        }
        return dataSource;
    }

    private static HikariDataSource createDataSource() {
        String jdbcUrl = AppConfig.getJdbcUrl();
        String dbUser = AppConfig.getMysqlUsername();
        String dbPassword = AppConfig.getMysqlPassword();

        logger.info("Initializing HikariCP connection pool for: {}", sanitizeUrl(jdbcUrl));

        HikariConfig config = new HikariConfig();
        config.setDriverClassName("com.mysql.cj.jdbc.Driver");
        config.setJdbcUrl(jdbcUrl);
        config.setUsername(dbUser);
        config.setPassword(dbPassword);

        // Pool Sizing and Timeouts
        config.setMaximumPoolSize(AppConfig.getInt("db.pool.maximumPoolSize", 10));
        config.setMinimumIdle(AppConfig.getInt("db.pool.minimumIdle", 2));
        config.setIdleTimeout(AppConfig.getLong("db.pool.idleTimeout", 30000));
        config.setConnectionTimeout(AppConfig.getLong("db.pool.connectionTimeout", 20000));
        config.setMaxLifetime(AppConfig.getLong("db.pool.maxLifetime", 1800000));
        config.setPoolName("FraudDetectionHikariPool");

        // MySQL Connector/J High-Performance Optimizations
        config.addDataSourceProperty("cachePrepStmts", "true");
        config.addDataSourceProperty("prepStmtCacheSize", "250");
        config.addDataSourceProperty("prepStmtCacheSqlLimit", "2048");
        config.addDataSourceProperty("useServerPrepStmts", "true");
        config.addDataSourceProperty("useLocalSessionState", "true");
        config.addDataSourceProperty("rewriteBatchedStatements", "true");
        config.addDataSourceProperty("cacheResultSetMetadata", "true");
        config.addDataSourceProperty("cacheServerConfiguration", "true");
        config.addDataSourceProperty("elideSetAutoCommits", "true");
        config.addDataSourceProperty("maintainTimeStats", "false");

        return new HikariDataSource(config);
    }

    /**
     * Acquires a validated connection from the shared pool.
     * Callers must always close the connection using try-with-resources.
     */
    public static Connection getConnection() throws SQLException {
        return getDataSource().getConnection();
    }

    /**
     * Checks whether the connection pool is currently initialized and open.
     */
    public static boolean isPoolActive() {
        return dataSource != null && !dataSource.isClosed();
    }

    /**
     * Gracefully closes the connection pool upon application shutdown.
     */
    public static synchronized void closePool() {
        if (dataSource != null && !dataSource.isClosed()) {
            logger.info("Shutting down HikariCP connection pool...");
            dataSource.close();
            dataSource = null;
        }
    }

    /**
     * Evicts a tainted or broken connection from the HikariCP pool.
     * When evicted, the underlying physical connection is destroyed rather than returned
     * to the pool for reuse upon close().
     *
     * @param connection the pooled connection to evict
     */
    public static void evictConnection(Connection connection) {
        if (connection != null && dataSource != null && !dataSource.isClosed()) {
            try {
                dataSource.evictConnection(connection);
                logger.warn("Explicitly evicted tainted connection from HikariCP pool.");
            } catch (Exception e) {
                logger.error("Failed to evict connection from pool: {}", e.getMessage(), e);
            }
        }
    }

    /**
     * Sets the active dataSource instance (for testing or reset purposes).
     *
     * @param ds the HikariDataSource instance or null
     */
    public static void setDataSourceForTesting(HikariDataSource ds) {
        dataSource = ds;
    }

    /**
     * Sanitizes a JDBC URL for safe logging without exposing embedded credentials.
     */
    public static String sanitizeUrl(String url) {
        if (url == null) {
            return "";
        }
        return url.replaceAll(":[^:@]+@", ":****@");
    }
}
