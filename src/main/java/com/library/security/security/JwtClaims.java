package com.library.security.security;

import java.time.Instant;
import java.util.Set;

public record JwtClaims(
        String subject,
        String role,
        String issuer,
        String audience,
        Instant issuedAt,
        Instant expiresAt,
        String tokenId
) {
    public static final Set<String> ALLOWED_ROLES = Set.of("ROLE_LIBRARIAN", "ROLE_MEMBER");
}
