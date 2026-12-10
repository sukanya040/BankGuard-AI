package com.frauddetection.model.enums;

/**
 * Categorical fraud risk levels strictly consistent with MySQL CHECK constraints:
 * - LOW:    0 to 29
 * - MEDIUM: 30 to 59
 * - HIGH:   60 to 100
 */
public enum RiskLevel {
    LOW(0, 29),
    MEDIUM(30, 59),
    HIGH(60, 100);

    private final int minScore;
    private final int maxScore;

    RiskLevel(int minScore, int maxScore) {
        this.minScore = minScore;
        this.maxScore = maxScore;
    }

    public int getMinScore() {
        return minScore;
    }

    public int getMaxScore() {
        return maxScore;
    }

    /**
     * Resolves the RiskLevel corresponding to an integer score [0, 100].
     * @param score risk score
     * @return RiskLevel (LOW, MEDIUM, or HIGH)
     * @throws IllegalArgumentException if score is outside [0, 100]
     */
    public static RiskLevel fromScore(int score) {
        if (score < 0 || score > 100) {
            throw new IllegalArgumentException("Risk score must be between 0 and 100. Received: " + score);
        }
        if (score <= 29) {
            return LOW;
        } else if (score <= 59) {
            return MEDIUM;
        } else {
            return HIGH;
        }
    }

    public static RiskLevel fromString(String str) {
        if (str == null || str.isBlank()) {
            return LOW;
        }
        return RiskLevel.valueOf(str.trim().toUpperCase());
    }
}

