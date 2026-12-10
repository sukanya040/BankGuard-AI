package com.frauddetection.model;

import com.frauddetection.model.enums.NotificationType;

import java.time.Instant;
import java.util.Objects;

/**
 * Represents a customer or administrative in-app notification mapping to 'notifications'.
 * Enforces read_at population if and only if isRead is true.
 */
public class Notification {

    private Long notificationId;
    private String userId;
    private Long transactionId;
    private Long alertId;
    private NotificationType notificationType;
    private String title;
    private String message;
    private boolean isRead;
    private Instant createdAt;
    private Instant readAt;

    public Notification() {
        this.notificationType = NotificationType.TRANSACTION_CONFIRMATION;
        this.isRead = false;
    }

    public Notification(Long notificationId, String userId, Long transactionId, 
                        Long alertId, NotificationType notificationType, String title, 
                        String message, boolean isRead, Instant createdAt, Instant readAt) {
        this.notificationId = notificationId;
        this.userId = userId;
        this.transactionId = transactionId;
        this.alertId = alertId;
        this.notificationType = notificationType != null ? notificationType : NotificationType.TRANSACTION_CONFIRMATION;
        this.title = title;
        this.message = message;
        this.isRead = isRead;
        this.createdAt = createdAt;
        this.readAt = readAt;
    }

    public Long getNotificationId() {
        return notificationId;
    }

    public void setNotificationId(Long notificationId) {
        this.notificationId = notificationId;
    }

    public String getUserId() {
        return userId;
    }

    public void setUserId(String userId) {
        this.userId = userId;
    }

    public Long getTransactionId() {
        return transactionId;
    }

    public void setTransactionId(Long transactionId) {
        this.transactionId = transactionId;
    }

    public Long getAlertId() {
        return alertId;
    }

    public void setAlertId(Long alertId) {
        this.alertId = alertId;
    }

    public NotificationType getNotificationType() {
        return notificationType;
    }

    public void setNotificationType(NotificationType notificationType) {
        this.notificationType = notificationType;
    }

    public String getTitle() {
        return title;
    }

    public void setTitle(String title) {
        this.title = title;
    }

    public String getMessage() {
        return message;
    }

    public void setMessage(String message) {
        this.message = message;
    }

    public boolean isRead() {
        return isRead;
    }

    public void setRead(boolean read) {
        isRead = read;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }

    public Instant getReadAt() {
        return readAt;
    }

    public void setReadAt(Instant readAt) {
        this.readAt = readAt;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof Notification that)) return false;
        return Objects.equals(notificationId, that.notificationId);
    }

    @Override
    public int hashCode() {
        return Objects.hashCode(notificationId);
    }

    @Override
    public String toString() {
        return "Notification{" +
                "notificationId=" + notificationId +
                ", userId='" + userId + '\'' +
                ", transactionId=" + transactionId +
                ", alertId=" + alertId +
                ", notificationType=" + notificationType +
                ", title='" + title + '\'' +
                ", isRead=" + isRead +
                ", createdAt=" + createdAt +
                ", readAt=" + readAt +
                '}';
    }
}

