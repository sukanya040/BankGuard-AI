package com.frauddetection.model.enums;

/**
 * User role for authorization.
 * Restricted strictly to USER and ADMIN in the MySQL profiles schema.
 */
public enum UserRole {
    USER,
    ADMIN;

    public static UserRole fromString(String roleStr) {
        if (roleStr == null || roleStr.isBlank()) {
            return USER;
        }
        return UserRole.valueOf(roleStr.trim().toUpperCase());
    }
}

