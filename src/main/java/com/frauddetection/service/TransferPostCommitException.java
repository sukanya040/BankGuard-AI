package com.frauddetection.service;

/**
 * Exception thrown when an unexpected failure occurs AFTER a transfer has successfully committed.
 * Clearly distinguishes post-commit anomalies from pre-commit failures so that callers know
 * the financial ledger updates are already permanent and must NEVER be retried.
 */
public class TransferPostCommitException extends RuntimeException {

    private final TransferResult transferResult;

    public TransferPostCommitException(String message, Throwable cause, TransferResult transferResult) {
        super(message, cause);
        this.transferResult = transferResult;
    }

    public TransferResult getTransferResult() {
        return transferResult;
    }
}

