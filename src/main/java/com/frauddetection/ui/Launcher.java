package com.frauddetection.ui;

/**
 * Bootstrap launcher for the JavaFX desktop application.
 *
 * <p>Does not extend {@link javafx.application.Application}, which bypasses the JDK 11+
 * {@code LauncherHelper} check when running from the classpath. This allows launching the
 * application via standard classpath execution:
 * {@code java -cp "target/classes;target/dependency/*" com.frauddetection.ui.Launcher}
 * as well as via Maven:
 * {@code mvn javafx:run}
 * </p>
 */
public class Launcher {

    public static void main(String[] args) {
        MainApp.main(args);
    }
}

