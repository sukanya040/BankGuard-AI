package com.frauddetection.security;

import com.frauddetection.model.enums.UserRole;

import java.util.Objects;

/**
 * Enforces role-based access control (RBAC) and customer data isolation
 * on the backend service and DAO layer.
 *
 * Prevents unauthorized access even if UI screens are bypassed or manipulated.
 */
public final class RoleGuard {

    private RoleGuard() {
        // Utility class; prevent instantiation
    }

    /**
     * Asserts that a session exists and has the required role.
     */
    public static void requireRole(UserSession session, UserRole requiredRole) {
        if (session == null) {
            throw new AuthorizationException("Access denied: User is not authenticated.");
        }
        if (requiredRole != null && !requiredRole.equals(session.getRole())) {
            throw new AuthorizationException(String.format(
                    "Access denied: Operation requires '%s' role, but user has '%s'.",
                    requiredRole, session.getRole()
            ));
        }
    }

    /**
     * Asserts that the authenticated session possesses the ADMIN role.
     */
    public static void requireAdmin(UserSession session) {
        requireRole(session, UserRole.ADMIN);
    }

    /**
     * Asserts that the authenticated session is logged in (USER or ADMIN).
     */
    public static void requireAuthenticated(UserSession session) {
        if (session == null) {
            throw new AuthorizationException("Access denied: User is not authenticated.");
        }
    }

    /**
     * Enforces customer data isolation.
     * Administrators can access all records for investigation purposes.
     * Standard customers can ONLY access their own account and transaction records.
     *
     * @param session current user session
     * @param targetUserId owner user_id of the target resource
     */
    public static void checkCustomerDataIsolation(UserSession session, String targetUserId) {
        requireAuthenticated(session);
        if (session.isAdmin()) {
            return; // Admins have system-wide investigation privileges
        }
        if (targetUserId == null || !session.getUserId().equals(targetUserId)) {
            throw new AuthorizationException(String.format(
                    "Access denied: Customer '%s' cannot view or modify data belonging to user '%s'.",
                    session.getUserId(), targetUserId
            ));
        }
    }

    /**
     * Verifies that the user owns the specified account ID or is an administrator.
     */
    public static void checkAccountOwnership(UserSession session, String accountOwnerUserId) {
        checkCustomerDataIsolation(session, accountOwnerUserId);
    }
}

