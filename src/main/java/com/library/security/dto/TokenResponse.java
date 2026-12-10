package com.library.security.dto;

import java.time.Instant;

public record TokenResponse(
        String token,
        String tokenType,
        Instant issuedAt,
        Instant expiresAt,
        String subject,
        String role
) {}
