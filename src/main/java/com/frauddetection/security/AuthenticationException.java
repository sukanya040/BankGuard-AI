package com.frauddetection.security;

/**
 * Thrown when user authentication fails due to invalid credentials,
 * inactive account status, or non-existent profile.
 */
public class AuthenticationException extends Exception {

    public AuthenticationException(String message) {
        super(message);
    }

    public AuthenticationException(String message, Throwable cause) {
        super(message, cause);
    }
}

