package com.library.security.security;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

@Service
public class JwtService {

    private static final Logger log = LoggerFactory.getLogger(JwtService.class);
    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final String EXPECTED_ALG = "HS256";
    private static final String EXPECTED_TYP = "JWT";
    private static final int MIN_SECRET_BYTES = 32;
    private static final Pattern USERNAME_PATTERN = Pattern.compile("^[a-zA-Z0-9._-]{3,64}$");
    private static final Base64.Encoder B64_URL_ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64_URL_DECODER = Base64.getUrlDecoder();

    private final byte[] signingKey;
    private final String issuer;
    private final String audience;
    private final long defaultExpirationSeconds;
    private final long clockSkewSeconds;
    private final int maxTokenLength;
    private final Clock clock;
    private final ObjectMapper objectMapper;

    @Autowired
    public JwtService(JwtProperties properties, Clock clock, ObjectMapper objectMapper) {
        this.signingKey = resolveSigningKey(properties.getSecret(), properties.isRequireConfiguredSecret());
        this.issuer = properties.getIssuer();
        this.audience = properties.getAudience();
        this.defaultExpirationSeconds = properties.getExpirationSeconds();
        this.clockSkewSeconds = properties.getClockSkewSeconds();
        this.maxTokenLength = properties.getMaxTokenLength();
        this.clock = clock;
        this.objectMapper = objectMapper;
        log.info("Initialized JwtService with issuer={}, audience={}, defaultTtl={}s, clockSkew={}s",
                issuer, audience, defaultExpirationSeconds, clockSkewSeconds);
    }

    private static byte[] resolveSigningKey(String configuredSecret, boolean requireConfiguredSecret) {
        if (configuredSecret == null || configuredSecret.isBlank()) {
            if (requireConfiguredSecret) {
                throw new IllegalStateException(
                        "app.jwt.secret (JWT_SECRET) must be configured when app.jwt.require-configured-secret=true."
                );
            }
            byte[] ephemeral = new byte[MIN_SECRET_BYTES];
            new SecureRandom().nextBytes(ephemeral);
            log.warn("app.jwt.secret is not configured; generated an ephemeral 256-bit HMAC signing key for this runtime.");
            return ephemeral;
        }
        byte[] keyBytes = configuredSecret.getBytes(StandardCharsets.UTF_8);
        if (keyBytes.length < MIN_SECRET_BYTES) {
            throw new IllegalStateException("app.jwt.secret must be at least 32 bytes (256 bits) for HS256.");
        }
        return keyBytes;
    }

    public JwtTokenResult generateToken(String username, String role) {
        return generateToken(username, role, defaultExpirationSeconds);
    }

    public JwtTokenResult generateToken(String username, String role, long ttlSeconds) {
        validateGenerationInputs(username, role, ttlSeconds);

        Instant issuedAt = Instant.now(clock);
        Instant expiresAt = issuedAt.plusSeconds(ttlSeconds);
        String tokenId = UUID.randomUUID().toString();
        String trimmedSubject = username.trim();

        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", EXPECTED_ALG);
        header.put("typ", EXPECTED_TYP);

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("sub", trimmedSubject);
        payload.put("role", role);
        payload.put("iss", issuer);
        payload.put("aud", audience);
        payload.put("iat", issuedAt.getEpochSecond());
        payload.put("nbf", issuedAt.getEpochSecond());
        payload.put("exp", expiresAt.getEpochSecond());
        payload.put("jti", tokenId);

        String headerB64 = encodeJsonSegment(header);
        String payloadB64 = encodeJsonSegment(payload);
        String signingInput = headerB64 + "." + payloadB64;
        String signatureB64 = B64_URL_ENCODER.encodeToString(computeHmac(signingInput));

        log.info("Issued JWT jti={} subject={} role={} expiresAt={}", tokenId, trimmedSubject, role, expiresAt);
        return new JwtTokenResult(signingInput + "." + signatureB64, issuedAt, expiresAt, trimmedSubject, role);
    }

    public JwtClaims verifyAndParse(String token) {
        if (token == null || token.isBlank()) {
            throw new JwtAuthenticationException("AUTH_TOKEN_MISSING", "Bearer token is missing.");
        }
        if (token.length() > maxTokenLength) {
            throw new JwtAuthenticationException("AUTH_TOKEN_MALFORMED", "Token exceeds maximum allowed length.");
        }

        String[] parts = token.split("\\.", -1);
        if (parts.length != 3 || parts[0].isEmpty() || parts[1].isEmpty() || parts[2].isEmpty()) {
            throw new JwtAuthenticationException("AUTH_TOKEN_MALFORMED", "Malformed JWT structure.");
        }

        Map<String, Object> header = decodeJsonSegment(parts[0], "header");
        if (!EXPECTED_ALG.equals(header.get("alg")) || !EXPECTED_TYP.equals(header.get("typ"))) {
            throw new JwtAuthenticationException("AUTH_ALGORITHM_UNSUPPORTED", "Unsupported JWT header algorithm or type.");
        }

        byte[] providedSignature;
        try {
            providedSignature = B64_URL_DECODER.decode(parts[2]);
        } catch (IllegalArgumentException ex) {
            throw new JwtAuthenticationException("AUTH_TOKEN_MALFORMED", "Malformed JWT signature encoding.", ex);
        }

        byte[] expectedSignature = computeHmac(parts[0] + "." + parts[1]);
        if (!MessageDigest.isEqual(expectedSignature, providedSignature)) {
            throw new JwtAuthenticationException("AUTH_SIGNATURE_INVALID", "Invalid JWT signature.");
        }

        Map<String, Object> payload = decodeJsonSegment(parts[1], "payload");

        String tokenIssuer = asNonBlankString(payload.get("iss"), "iss");
        if (!issuer.equals(tokenIssuer)) {
            throw new JwtAuthenticationException("AUTH_CLAIM_INVALID", "Invalid token issuer.");
        }

        String tokenAudience = asNonBlankString(payload.get("aud"), "aud");
        if (!audience.equals(tokenAudience)) {
            throw new JwtAuthenticationException("AUTH_CLAIM_INVALID", "Invalid token audience.");
        }

        String subject = asNonBlankString(payload.get("sub"), "sub");
        if (!USERNAME_PATTERN.matcher(subject).matches()) {
            throw new JwtAuthenticationException("AUTH_CLAIM_INVALID", "Invalid token subject.");
        }

        String role = asNonBlankString(payload.get("role"), "role");
        if (!JwtClaims.ALLOWED_ROLES.contains(role)) {
            throw new JwtAuthenticationException("AUTH_CLAIM_INVALID", "Disallowed role claim.");
        }

        Instant issuedAt = asEpochInstant(payload.get("iat"), "iat");
        Instant expiresAt = asEpochInstant(payload.get("exp"), "exp");
        Instant notBefore = payload.containsKey("nbf") ? asEpochInstant(payload.get("nbf"), "nbf") : issuedAt;
        String tokenId = asNonBlankString(payload.get("jti"), "jti");

        Instant now = Instant.now(clock);
        if (!now.isBefore(expiresAt)) {
            throw new JwtAuthenticationException("AUTH_TOKEN_EXPIRED", "JWT token has expired.");
        }
        if (notBefore.isAfter(now.plusSeconds(clockSkewSeconds))) {
            throw new JwtAuthenticationException("AUTH_TOKEN_NOT_ACTIVE", "JWT token is not active yet.");
        }
        if (issuedAt.isAfter(now.plusSeconds(clockSkewSeconds))) {
            throw new JwtAuthenticationException("AUTH_CLAIM_INVALID", "JWT issued-at timestamp is invalid.");
        }

        return new JwtClaims(subject, role, tokenIssuer, tokenAudience, issuedAt, expiresAt, tokenId);
    }

    public JwtTokenResult renewToken(JwtClaims currentClaims, String requestedRole, long ttlSeconds) {
        if (currentClaims == null) {
            throw new JwtAuthenticationException("AUTH_TOKEN_MISSING", "Authenticated token claims are required for renewal.");
        }
        if (!issuer.equals(currentClaims.issuer())) {
            throw new JwtAuthenticationException("AUTH_CLAIM_INVALID", "Token issuer does not match current authority.");
        }
        if (!audience.equals(currentClaims.audience())) {
            throw new JwtAuthenticationException("AUTH_CLAIM_INVALID", "Token audience does not match current service.");
        }
        if (!Instant.now(clock).isBefore(currentClaims.expiresAt())) {
            throw new JwtAuthenticationException("AUTH_TOKEN_EXPIRED", "Expired tokens cannot be renewed.");
        }

        String effectiveRole = (requestedRole == null || requestedRole.isBlank())
                ? currentClaims.role()
                : requestedRole;

        if (!JwtClaims.ALLOWED_ROLES.contains(effectiveRole)) {
            throw new IllegalArgumentException("Role must be one of: ROLE_LIBRARIAN, ROLE_MEMBER.");
        }
        if ("ROLE_MEMBER".equals(currentClaims.role()) && "ROLE_LIBRARIAN".equals(effectiveRole)) {
            log.warn("Blocked role escalation during renewal for subject={} currentRole={}",
                    currentClaims.subject(), currentClaims.role());
            throw new AccessDeniedException(
                    "Members cannot elevate their role to ROLE_LIBRARIAN during token renewal."
            );
        }

        log.info("Renewed JWT previousJti={} subject={} role={}", currentClaims.tokenId(), currentClaims.subject(), effectiveRole);
        return generateToken(currentClaims.subject(), effectiveRole, ttlSeconds);
    }

    private void validateGenerationInputs(String username, String role, long ttlSeconds) {
        if (username == null || username.isBlank()) {
            throw new IllegalArgumentException("Username must not be blank.");
        }
        String trimmed = username.trim();
        if (!USERNAME_PATTERN.matcher(trimmed).matches()) {
            throw new IllegalArgumentException("Username must be 3-64 characters using letters, digits, '.', '_', or '-'.");
        }
        if (role == null || !JwtClaims.ALLOWED_ROLES.contains(role)) {
            throw new IllegalArgumentException("Role must be one of: ROLE_LIBRARIAN, ROLE_MEMBER.");
        }
        if (ttlSeconds < 60 || ttlSeconds > 86400) {
            throw new IllegalArgumentException("Token TTL must be between 60 and 86400 seconds.");
        }
    }

    private String encodeJsonSegment(Map<String, Object> data) {
        try {
            byte[] jsonBytes = objectMapper.writeValueAsBytes(data);
            return B64_URL_ENCODER.encodeToString(jsonBytes);
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to serialize JWT segment.", ex);
        }
    }

    private Map<String, Object> decodeJsonSegment(String segment, String label) {
        try {
            byte[] decoded = B64_URL_DECODER.decode(segment);
            return objectMapper.readValue(decoded, new TypeReference<>() {});
        } catch (Exception ex) {
            throw new JwtAuthenticationException("AUTH_TOKEN_MALFORMED", "Malformed JWT " + label + ".", ex);
        }
    }

    private byte[] computeHmac(String signingInput) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(signingKey, HMAC_ALGORITHM));
            return mac.doFinal(signingInput.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Unable to compute HMAC-SHA256 signature.", ex);
        }
    }

    private static String asNonBlankString(Object value, String claimName) {
        if (!(value instanceof String str) || str.isBlank()) {
            throw new JwtAuthenticationException("AUTH_CLAIM_INVALID", "Missing or invalid JWT claim: " + claimName);
        }
        return str;
    }

    private static Instant asEpochInstant(Object value, String claimName) {
        if (value instanceof Number num) {
            return Instant.ofEpochSecond(num.longValue());
        }
        throw new JwtAuthenticationException("AUTH_CLAIM_INVALID", "Missing or invalid numeric JWT claim: " + claimName);
    }

    public record JwtTokenResult(
            String token,
            Instant issuedAt,
            Instant expiresAt,
            String subject,
            String role
    ) {}
}
