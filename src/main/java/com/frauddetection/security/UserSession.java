package com.frauddetection.security;

import com.frauddetection.model.Profile;
import com.frauddetection.model.enums.UserRole;

import java.util.Objects;

/**
 * Encapsulates an active authenticated user session.
 * Does NOT contain password hashes or raw credentials.
 */
public final class UserSession {

    private final String userId;
    private final String email;
    private final String fullName;
    private final UserRole role;

    public UserSession(String userId, String email, String fullName, UserRole role) {
        this.userId = Objects.requireNonNull(userId, "userId must not be null");
        this.email = Objects.requireNonNull(email, "email must not be null");
        this.fullName = Objects.requireNonNull(fullName, "fullName must not be null");
        this.role = role != null ? role : UserRole.USER;
    }

    public static UserSession fromProfile(Profile profile) {
        Objects.requireNonNull(profile, "Profile must not be null");
        return new UserSession(
                profile.getId(),
                profile.getEmail(),
                profile.getFullName(),
                profile.getRole()
        );
    }

    public String getUserId() {
        return userId;
    }

    public String getEmail() {
        return email;
    }

    public String getFullName() {
        return fullName;
    }

    public UserRole getRole() {
        return role;
    }

    public boolean isAdmin() {
        return UserRole.ADMIN.equals(this.role);
    }

    public boolean isUser() {
        return UserRole.USER.equals(this.role);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof UserSession that)) return false;
        return Objects.equals(userId, that.userId);
    }

    @Override
    public int hashCode() {
        return Objects.hashCode(userId);
    }

    @Override
    public String toString() {
        return "UserSession{" +
                "userId='" + userId + '\'' +
                ", email='" + email + '\'' +
                ", fullName='" + fullName + '\'' +
                ", role=" + role +
                '}';
    }
}

