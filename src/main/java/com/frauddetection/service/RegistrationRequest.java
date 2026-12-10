package com.frauddetection.service;

/**
 * Encapsulates registration input from the customer registration form.
 * Intentionally does NOT include a role field: public registration strictly creates USER profiles.
 * Requires an existing bank account number to verify and link during customer onboarding.
 */
public class RegistrationRequest {

    private String email;
    private String password;
    private String fullName;
    private String accountNumber;

    public RegistrationRequest() {
    }

    public RegistrationRequest(String email, String password, String fullName) {
        this(email, password, fullName, null);
    }

    public RegistrationRequest(String email, String password, String fullName, String accountNumber) {
        this.email = email;
        this.password = password;
        this.fullName = fullName;
        this.accountNumber = accountNumber;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public String getPassword() {
        return password;
    }

    public void setPassword(String password) {
        this.password = password;
    }

    public String getFullName() {
        return fullName;
    }

    public void setFullName(String fullName) {
        this.fullName = fullName;
    }

    public String getAccountNumber() {
        return accountNumber;
    }

    public void setAccountNumber(String accountNumber) {
        this.accountNumber = accountNumber;
    }

    @Override
    public String toString() {
        return "RegistrationRequest{" +
                "email='" + email + '\'' +
                ", fullName='" + fullName + '\'' +
                ", accountNumber='" + accountNumber + '\'' +
                ", password='[PROTECTED]'" +
                '}';
    }
}
