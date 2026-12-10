package com.library.security.dto;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;

public record LoanRequest(
        @Min(value = 1, message = "bookId must be at least 1.")
        @Max(value = 100000, message = "bookId must not exceed 100000.")
        long bookId,

        @Min(value = 1, message = "days must be between 1 and 30.")
        @Max(value = 30, message = "days must be between 1 and 30.")
        int days
) {}
