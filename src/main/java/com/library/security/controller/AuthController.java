package com.library.security.controller;

import com.library.security.dto.TokenRenewRequest;
import com.library.security.dto.TokenRequest;
import com.library.security.dto.TokenResponse;
import com.library.security.security.JwtClaims;
import com.library.security.security.JwtProperties;
import com.library.security.security.JwtService;
import com.library.security.security.JwtService.JwtTokenResult;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class AuthController {

    private final JwtService jwtService;
    private final JwtProperties jwtProperties;

    public AuthController(JwtService jwtService, JwtProperties jwtProperties) {
        this.jwtService = jwtService;
        this.jwtProperties = jwtProperties;
    }

    @PostMapping("/auth/token")
    public ResponseEntity<TokenResponse> issueToken(@Valid @RequestBody TokenRequest request) {
        long ttl = request.ttlSeconds() != null
                ? request.ttlSeconds()
                : jwtProperties.getExpirationSeconds();

        JwtTokenResult result = jwtService.generateToken(request.username(), request.role(), ttl);

        return ResponseEntity.ok(new TokenResponse(
                result.token(),
                "Bearer",
                result.issuedAt(),
                result.expiresAt(),
                result.subject(),
                result.role()
        ));
    }

    @PostMapping("/auth/renew")
    @PreAuthorize("hasAnyRole('MEMBER', 'LIBRARIAN')")
    public ResponseEntity<TokenResponse> renewToken(
            @Valid @RequestBody(required = false) TokenRenewRequest request,
            Authentication authentication
    ) {
        JwtClaims currentClaims = extractClaims(authentication);
        String requestedRole = request != null ? request.requestedRole() : null;
        long ttl = (request != null && request.ttlSeconds() != null)
                ? request.ttlSeconds()
                : jwtProperties.getExpirationSeconds();

        JwtTokenResult result = jwtService.renewToken(currentClaims, requestedRole, ttl);

        return ResponseEntity.ok(new TokenResponse(
                result.token(),
                "Bearer",
                result.issuedAt(),
                result.expiresAt(),
                result.subject(),
                result.role()
        ));
    }

    @GetMapping("/auth/claims")
    @PreAuthorize("hasAnyRole('MEMBER', 'LIBRARIAN')")
    public ResponseEntity<JwtClaims> inspectClaims(Authentication authentication) {
        return ResponseEntity.ok(extractClaims(authentication));
    }

    @GetMapping("/health")
    public ResponseEntity<Map<String, String>> health() {
        return ResponseEntity.ok(Map.of("status", "UP"));
    }

    private JwtClaims extractClaims(Authentication authentication) {
        if (authentication.getDetails() instanceof JwtClaims claims) {
            return claims;
        }
        String role = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .findFirst()
                .orElse("ROLE_MEMBER");
        Instant now = Instant.now();
        return new JwtClaims(
                authentication.getName(),
                role,
                jwtProperties.getIssuer(),
                jwtProperties.getAudience(),
                now,
                now.plusSeconds(jwtProperties.getExpirationSeconds()),
                "session-claim"
        );
    }
}
