package com.frauddetection.security;

/**
 * Thrown when registration, transfer, or profile input fails business or format validation.
 */
public class ValidationException extends RuntimeException {

    public ValidationException(String message) {
        super(message);
    }

    public ValidationException(String message, Throwable cause) {
        super(message, cause);
    }
}

