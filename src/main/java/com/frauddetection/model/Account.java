package com.frauddetection.model;

import com.frauddetection.model.enums.AccountStatus;
import com.frauddetection.model.enums.RiskLevel;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.Objects;

/**
 * Represents a simulated customer bank account mapping directly to the 'accounts' MySQL table.
 * Standard initial balance: INR 50,000.00.
 */
public class Account {

    public static final BigDecimal DEFAULT_INITIAL_BALANCE = new BigDecimal("50000.00");
    public static final String DEFAULT_CURRENCY = "INR";

    private Long accountId;
    private String userId;
    private String accountNumber;
    private BigDecimal balance;
    private String currency;
    private int accountRiskScore;
    private RiskLevel accountRiskLevel;
    private AccountStatus status;
    private Instant createdAt;
    private Instant updatedAt;

    public Account() {
        this.balance = DEFAULT_INITIAL_BALANCE;
        this.currency = DEFAULT_CURRENCY;
        this.accountRiskScore = 0;
        this.accountRiskLevel = RiskLevel.LOW;
        this.status = AccountStatus.ACTIVE;
    }

    public Account(Long accountId, String userId, String accountNumber, BigDecimal balance, 
                   String currency, int accountRiskScore, RiskLevel accountRiskLevel, 
                   AccountStatus status, Instant createdAt, Instant updatedAt) {
        this.accountId = accountId;
        this.userId = userId;
        this.accountNumber = accountNumber;
        this.balance = balance != null ? balance : DEFAULT_INITIAL_BALANCE;
        this.currency = currency != null ? currency : DEFAULT_CURRENCY;
        this.accountRiskScore = accountRiskScore;
        this.accountRiskLevel = accountRiskLevel != null ? accountRiskLevel : RiskLevel.fromScore(accountRiskScore);
        this.status = status != null ? status : AccountStatus.ACTIVE;
        this.createdAt = createdAt;
        this.updatedAt = updatedAt;
    }

    public Long getAccountId() {
        return accountId;
    }

    public void setAccountId(Long accountId) {
        this.accountId = accountId;
    }

    public String getUserId() {
        return userId;
    }

    public void setUserId(String userId) {
        this.userId = userId;
    }

    public String getAccountNumber() {
        return accountNumber;
    }

    public void setAccountNumber(String accountNumber) {
        this.accountNumber = accountNumber;
    }

    public BigDecimal getBalance() {
        return balance;
    }

    public void setBalance(BigDecimal balance) {
        this.balance = balance;
    }

    public String getCurrency() {
        return currency;
    }

    public void setCurrency(String currency) {
        this.currency = currency;
    }

    public int getAccountRiskScore() {
        return accountRiskScore;
    }

    public void setAccountRiskScore(int accountRiskScore) {
        this.accountRiskScore = accountRiskScore;
        this.accountRiskLevel = RiskLevel.fromScore(accountRiskScore);
    }

    public RiskLevel getAccountRiskLevel() {
        return accountRiskLevel;
    }

    public void setAccountRiskLevel(RiskLevel accountRiskLevel) {
        this.accountRiskLevel = accountRiskLevel;
    }

    public AccountStatus getStatus() {
        return status;
    }

    public void setStatus(AccountStatus status) {
        this.status = status;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }

    public void setUpdatedAt(Instant updatedAt) {
        this.updatedAt = updatedAt;
    }

    public boolean isActive() {
        return AccountStatus.ACTIVE.equals(this.status);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof Account account)) return false;
        return Objects.equals(accountId, account.accountId);
    }

    @Override
    public int hashCode() {
        return Objects.hashCode(accountId);
    }

    @Override
    public String toString() {
        return "Account{" +
                "accountId=" + accountId +
                ", userId='" + userId + '\'' +
                ", accountNumber='" + accountNumber + '\'' +
                ", balance=" + balance +
                ", currency='" + currency + '\'' +
                ", accountRiskScore=" + accountRiskScore +
                ", accountRiskLevel=" + accountRiskLevel +
                ", status=" + status +
                ", createdAt=" + createdAt +
                ", updatedAt=" + updatedAt +
                '}';
    }
}

