package com.frauddetection.security;

/**
 * Thrown when an authenticated user attempts an operation or accesses a resource
 * for which they do not possess adequate role privileges or data ownership.
 */
public class AuthorizationException extends RuntimeException {

    public AuthorizationException(String message) {
        super(message);
    }

    public AuthorizationException(String message, Throwable cause) {
        super(message, cause);
    }
}

