package com.library.security.dto;

import java.time.Instant;

public record LoanResponse(
        long loanId,
        long bookId,
        String bookTitle,
        String borrower,
        int durationDays,
        Instant borrowedAt,
        Instant dueAt
) {}
