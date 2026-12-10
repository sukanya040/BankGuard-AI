package com.frauddetection.service;

import com.frauddetection.config.DatabaseConfig;
import com.frauddetection.dao.AccountDAO;
import com.frauddetection.dao.ProfileDAO;
import com.frauddetection.model.Account;
import com.frauddetection.model.Profile;
import com.frauddetection.model.enums.AccountStatus;
import com.frauddetection.model.enums.ProfileStatus;
import com.frauddetection.model.enums.RiskLevel;
import com.frauddetection.model.enums.UserRole;
import com.frauddetection.security.AuthenticationException;
import com.frauddetection.security.AuthorizationException;
import com.frauddetection.security.RoleGuard;
import com.frauddetection.security.UserSession;
import com.frauddetection.security.ValidationException;
import org.mindrot.jbcrypt.BCrypt;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.math.BigDecimal;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Authentication & Provisioning Service.
 *
 * Guarantees:
 * 1. BCrypt password hashing (Cost factor 12) - never stores or logs raw passwords.
 * 2. Public registration STRICTLY assigns UserRole.USER.
 * 3. Public registration creates Profile and initial Account atomically in one JDBC transaction.
 * 4. Generic error messages on login to prevent user enumeration.
 * 5. Rejection of suspended/inactive accounts.
 * 6. Admin provisioning is strictly restricted and separated from public registration.
 */
public class AuthService {

    private static final Logger logger = LoggerFactory.getLogger(AuthService.class);

    private static final Pattern EMAIL_PATTERN = Pattern.compile(
            "^[A-Za-z0-9+_.-]+@([A-Za-z0-9.-]+\\.[A-Za-z]{2,})$"
    );

    private static final SecureRandom RANDOM = new SecureRandom();

    private final ProfileDAO profileDAO;
    private final AccountDAO accountDAO;

    public AuthService() {
        this(new ProfileDAO(), new AccountDAO());
    }

    public AuthService(ProfileDAO profileDAO, AccountDAO accountDAO) {
        this.profileDAO = Objects.requireNonNull(profileDAO, "profileDAO must not be null");
        this.accountDAO = Objects.requireNonNull(accountDAO, "accountDAO must not be null");
    }

    /**
     * Public Customer Registration.
     * Atomically registers a customer profile with USER role and provisions a standard account.
     *
     * @param request customer registration details
     * @return UserSession of the newly registered user
     * @throws ValidationException if input fails validation
     * @throws SQLException on database transaction error
     */
    public UserSession register(RegistrationRequest request) throws ValidationException, SQLException {
        try (Connection conn = DatabaseConfig.getConnection()) {
            return register(conn, request);
        }
    }

    /**
     * Public Customer Registration within an explicit connection / transaction boundary.
     * Atomically creates Profile and initial Account with rollback on failure.
     */
    public UserSession register(Connection conn, RegistrationRequest request) throws ValidationException, SQLException {
        if (request == null) {
            throw new ValidationException("Registration request cannot be null.");
        }

        validateRegistrationInput(request.getEmail(), request.getPassword(), request.getFullName(), request.getAccountNumber());

        String cleanEmail = request.getEmail().trim().toLowerCase();
        String cleanFullName = request.getFullName().trim();
        String cleanAccountNumber = request.getAccountNumber().trim();

        // Check for duplicate email
        Optional<Profile> existing = profileDAO.findByEmail(cleanEmail);
        if (existing.isPresent()) {
            throw new ValidationException("An account with this email address already exists.");
        }

        // Hash password with BCrypt (cost factor 12)
        String passwordHash = hashPassword(request.getPassword());

        String userId = UUID.randomUUID().toString();
        Instant now = Instant.now();

        // Atomic JDBC Transaction: Verify Account -> Create Profile -> Link Account
        conn.setAutoCommit(false);
        try {
            // 1. Verify Account exists in MySQL accounts table under row lock (FOR UPDATE)
            Optional<Account> optAccount = accountDAO.findByAccountNumber(conn, cleanAccountNumber, true);
            if (optAccount.isEmpty()) {
                throw new ValidationException("Invalid account number. Please enter a valid existing bank account number.");
            }

            Account existingAccount = optAccount.get();
            if (existingAccount.getUserId() != null && !existingAccount.getUserId().isBlank()) {
                throw new ValidationException("This bank account is already registered. Please use another account number.");
            }

            // 2. Create Profile - STRICTLY USER role (omits role in INSERT to use DB default)
            Profile profile = new Profile();
            profile.setId(userId);
            profile.setEmail(cleanEmail);
            profile.setPasswordHash(passwordHash);
            profile.setFullName(cleanFullName);
            profile.setRole(UserRole.USER); // Enforce USER role in-memory
            profile.setStatus(ProfileStatus.ACTIVE);
            profile.setCreatedAt(now);
            profile.setUpdatedAt(now);

            profileDAO.insert(conn, profile);

            // 3. Link existing bank account to the newly registered customer profile
            boolean assigned = accountDAO.assignToUser(conn, cleanAccountNumber, userId);
            if (!assigned) {
                throw new ValidationException("This bank account is already registered. Please use another account number.");
            }

            conn.commit();
            logger.info("Registered new user and linked existing account atomically: userId={}, account={}", userId, cleanAccountNumber);

            return UserSession.fromProfile(profile);

        } catch (Exception e) {
            conn.rollback();
            logger.error("Transaction rolled back during customer registration for {}: {}", cleanEmail, e.getMessage());
            throw e;
        } finally {
            conn.setAutoCommit(true);
        }
    }

    /**
     * User Authentication (Login).
     *
     * @param email user email
     * @param plainPassword plain text password
     * @return UserSession containing authenticated user details (without password hash)
     * @throws AuthenticationException on invalid credentials or inactive account
     * @throws SQLException on database error
     */
    public UserSession login(String email, String plainPassword) throws AuthenticationException, SQLException {
        if (email == null || email.isBlank() || plainPassword == null || plainPassword.isEmpty()) {
            throw new AuthenticationException("Invalid email or password.");
        }

        String cleanEmail = email.trim().toLowerCase();
        Optional<Profile> optProfile = profileDAO.findByEmail(cleanEmail);

        if (optProfile.isEmpty()) {
            // Constant-time dummy verification could be used to mitigate timing attacks; 
            // generic exception prevents user enumeration.
            throw new AuthenticationException("Invalid email or password.");
        }

        Profile profile = optProfile.get();

        boolean passwordMatches;
        try {
            passwordMatches = BCrypt.checkpw(plainPassword, profile.getPasswordHash());
        } catch (Exception e) {
            logger.warn("BCrypt verification error for user {}: {}", cleanEmail, e.getMessage());
            throw new AuthenticationException("Invalid email or password.");
        }

        if (!passwordMatches) {
            throw new AuthenticationException("Invalid email or password.");
        }

        if (!profile.isActive()) {
            throw new AuthenticationException("Account is currently suspended or inactive. Please contact bank security.");
        }

        logger.info("User logged in successfully: userId={}, role={}", profile.getId(), profile.getRole());
        return UserSession.fromProfile(profile);
    }

    /**
     * Administrative Provisioning.
     * Strictly protected: can ONLY be invoked by an active ADMIN session.
     */
    public UserSession provisionAdmin(UserSession executingAdmin, String email, 
                                      String plainPassword, String fullName) 
            throws AuthorizationException, ValidationException, SQLException {
        RoleGuard.requireAdmin(executingAdmin);

        validateRegistrationInput(email, plainPassword, fullName);

        String cleanEmail = email.trim().toLowerCase();
        String cleanFullName = fullName.trim();

        if (profileDAO.findByEmail(cleanEmail).isPresent()) {
            throw new ValidationException("An administrator with this email already exists.");
        }

        String passwordHash = hashPassword(plainPassword);
        String adminId = UUID.randomUUID().toString();
        Instant now = Instant.now();

        Profile adminProfile = new Profile();
        adminProfile.setId(adminId);
        adminProfile.setEmail(cleanEmail);
        adminProfile.setPasswordHash(passwordHash);
        adminProfile.setFullName(cleanFullName);
        adminProfile.setRole(UserRole.ADMIN);
        adminProfile.setStatus(ProfileStatus.ACTIVE);
        adminProfile.setCreatedAt(now);
        adminProfile.setUpdatedAt(now);

        profileDAO.insertWithRole(adminProfile);
        logger.info("Administrator provisioned successfully by {}: adminId={}", executingAdmin.getUserId(), adminId);

        return UserSession.fromProfile(adminProfile);
    }

    // =========================================================================
    // Static Security and Validation Utilities
    // =========================================================================

    public static String hashPassword(String plainPassword) {
        if (plainPassword == null || plainPassword.isEmpty()) {
            throw new ValidationException("Password cannot be empty.");
        }
        return BCrypt.hashpw(plainPassword, BCrypt.gensalt(12));
    }

    public static boolean verifyPassword(String plainPassword, String hashedPassword) {
        if (plainPassword == null || hashedPassword == null) {
            return false;
        }
        try {
            return BCrypt.checkpw(plainPassword, hashedPassword);
        } catch (Exception e) {
            return false;
        }
    }

    public static void validateRegistrationInput(String email, String password, String fullName) {
        validateEmail(email);
        validatePassword(password);
        validateFullName(fullName);
    }

    public static void validateRegistrationInput(String email, String password, String fullName, String accountNumber) {
        validateEmail(email);
        validatePassword(password);
        validateFullName(fullName);
        validateAccountNumber(accountNumber);
    }

    public static void validateAccountNumber(String accountNumber) {
        if (accountNumber == null || accountNumber.isBlank()) {
            throw new ValidationException("Existing bank account number is required.");
        }
    }

    public static void validateEmail(String email) {
        if (email == null || email.isBlank()) {
            throw new ValidationException("Email address is required.");
        }
        String clean = email.trim();
        if (!EMAIL_PATTERN.matcher(clean).matches()) {
            throw new ValidationException("Invalid email format: '" + clean + "'.");
        }
    }

    public static void validatePassword(String password) {
        if (password == null || password.length() < 8) {
            throw new ValidationException("Password must be at least 8 characters long.");
        }
    }

    public static void validateFullName(String fullName) {
        if (fullName == null || fullName.trim().length() < 2) {
            throw new ValidationException("Full name must contain at least 2 characters.");
        }
    }

    /**
     * Generates a unique bank account number formatted as ACT-INR-XXXXXXXXXXXX.
     * Fits comfortably within VARCHAR(34).
     */
    public static String generateAccountNumber() {
        int randomPart = 100000 + RANDOM.nextInt(900000);
        long timePart = System.currentTimeMillis() % 1000000;
        return String.format("ACT-INR-%06d-%06d", timePart, randomPart);
    }
}

