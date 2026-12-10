package com.library.security.dto;

import java.time.Instant;

public record AuditSummaryResponse(
        int totalTitles,
        int totalAvailableCopies,
        int activeLoans,
        String requestedBy,
        Instant generatedAt
) {}
