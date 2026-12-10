package com.frauddetection.ui;

import javafx.application.Application;
import javafx.stage.Stage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Main JavaFX Application Entry Point.
 * Configured in pom.xml for javafx-maven-plugin.
 */
public class MainApp extends Application {

    private static final Logger logger = LoggerFactory.getLogger(MainApp.class);
    private ViewManager viewManager;

    @Override
    public void start(Stage primaryStage) {
        logger.info("Starting BankGuard AI JavaFX Desktop Interface...");

        viewManager = new ViewManager(primaryStage);

        // Ensure clean shutdown of connection pools and threads on window close
        primaryStage.setOnCloseRequest(event -> {
            logger.info("Application close requested. Triggering graceful shutdown...");
            if (viewManager != null) {
                viewManager.shutdown();
            }
        });

        // Launch into the primary login screen
        viewManager.showLogin();
    }

    @Override
    public void stop() {
        logger.info("Application stop() lifecycle callback triggered.");
        if (viewManager != null) {
            viewManager.shutdown();
        }
    }

    public static void main(String[] args) {
        launch(args);
    }
}

