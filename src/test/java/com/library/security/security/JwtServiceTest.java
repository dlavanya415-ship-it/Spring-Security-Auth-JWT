package com.library.security.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.security.access.AccessDeniedException;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtServiceTest {

    private static final String TEST_SECRET = "unit-test-hmac-secret-key-at-least-32-bytes!";
    private static final String TEST_ISSUER = "library-auth-service";
    private static final String TEST_AUDIENCE = "library-api";
    private final ObjectMapper objectMapper = new ObjectMapper();

    private JwtService createService(Instant fixedNow) {
        JwtProperties props = new JwtProperties();
        props.setSecret(TEST_SECRET);
        props.setRequireConfiguredSecret(true);
        props.setIssuer(TEST_ISSUER);
        props.setAudience(TEST_AUDIENCE);
        props.setExpirationSeconds(3600);
        props.setClockSkewSeconds(30);
        props.setMaxTokenLength(4096);
        return new JwtService(props, Clock.fixed(fixedNow, ZoneOffset.UTC), objectMapper);
    }

    @Test
    void enforcesExternalizedSecretRequirementAndMinimumLength() {
        JwtProperties missingProps = new JwtProperties();
        missingProps.setRequireConfiguredSecret(true);
        missingProps.setSecret("");

        assertThatThrownBy(() -> new JwtService(missingProps, Clock.systemUTC(), objectMapper))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("JWT_SECRET");

        JwtProperties shortProps = new JwtProperties();
        shortProps.setSecret("too-short-secret");

        assertThatThrownBy(() -> new JwtService(shortProps, Clock.systemUTC(), objectMapper))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("32 bytes");
    }

    @Test
    void generatesAndVerifiesValidTokenWithExternalizedClaims() {
        Instant now = Instant.parse("2026-06-01T12:00:00Z");
        JwtService service = createService(now);

        JwtService.JwtTokenResult issued = service.generateToken("alice.member", "ROLE_MEMBER", 1800);
        JwtClaims claims = service.verifyAndParse(issued.token());

        assertThat(claims.subject()).isEqualTo("alice.member");
        assertThat(claims.role()).isEqualTo("ROLE_MEMBER");
        assertThat(claims.issuer()).isEqualTo(TEST_ISSUER);
        assertThat(claims.audience()).isEqualTo(TEST_AUDIENCE);
        assertThat(claims.issuedAt()).isEqualTo(now);
        assertThat(claims.expiresAt()).isEqualTo(now.plusSeconds(1800));
        assertThat(claims.tokenId()).isNotBlank();
    }

    @Test
    void rejectsTamperedPayloadClaim() throws Exception {
        Instant now = Instant.parse("2026-06-01T12:00:00Z");
        JwtService service = createService(now);
        String token = service.generateToken("alice.member", "ROLE_MEMBER", 1800).token();

        String[] parts = token.split("\\.");
        String forgedPayload = Base64.getUrlEncoder().withoutPadding().encodeToString(
                objectMapper.writeValueAsBytes(Map.of(
                        "sub", "alice.member",
                        "role", "ROLE_LIBRARIAN",
                        "iss", TEST_ISSUER,
                        "aud", TEST_AUDIENCE,
                        "iat", now.getEpochSecond(),
                        "exp", now.plusSeconds(1800).getEpochSecond(),
                        "jti", "forged-id"
                ))
        );
        String tampered = parts[0] + "." + forgedPayload + "." + parts[2];

        assertThatThrownBy(() -> service.verifyAndParse(tampered))
                .isInstanceOf(JwtAuthenticationException.class)
                .satisfies(ex -> assertThat(((JwtAuthenticationException) ex).getErrorCode())
                        .isEqualTo("AUTH_SIGNATURE_INVALID"));
    }

    @Test
    void rejectsTamperedSignature() {
        Instant now = Instant.parse("2026-06-01T12:00:00Z");
        JwtService service = createService(now);
        String token = service.generateToken("alice.member", "ROLE_MEMBER", 1800).token();

        char last = token.charAt(token.length() - 1);
        char flipped = (last == 'A') ? 'B' : 'A';
        String tampered = token.substring(0, token.length() - 1) + flipped;

        assertThatThrownBy(() -> service.verifyAndParse(tampered))
                .isInstanceOf(JwtAuthenticationException.class)
                .satisfies(ex -> assertThat(((JwtAuthenticationException) ex).getErrorCode())
                        .isEqualTo("AUTH_SIGNATURE_INVALID"));
    }

    @Test
    void rejectsAlgNoneUnsignedToken() throws Exception {
        Instant now = Instant.parse("2026-06-01T12:00:00Z");
        JwtService service = createService(now);

        String header = Base64.getUrlEncoder().withoutPadding().encodeToString(
                objectMapper.writeValueAsBytes(Map.of("alg", "none", "typ", "JWT"))
        );
        String payload = Base64.getUrlEncoder().withoutPadding().encodeToString(
                objectMapper.writeValueAsBytes(Map.of(
                        "sub", "alice.member",
                        "role", "ROLE_LIBRARIAN",
                        "iss", TEST_ISSUER,
                        "aud", TEST_AUDIENCE,
                        "iat", now.getEpochSecond(),
                        "exp", now.plusSeconds(1800).getEpochSecond(),
                        "jti", "none-alg"
                ))
        );

        assertThatThrownBy(() -> service.verifyAndParse(header + "." + payload + ".fake"))
                .isInstanceOf(JwtAuthenticationException.class)
                .satisfies(ex -> assertThat(((JwtAuthenticationException) ex).getErrorCode())
                        .isEqualTo("AUTH_ALGORITHM_UNSUPPORTED"));
    }

    @Test
    void rejectsExpiredTokenDeterministically() {
        Instant t0 = Instant.parse("2026-06-01T12:00:00Z");
        JwtService issuerService = createService(t0);
        String token = issuerService.generateToken("bob.librarian", "ROLE_LIBRARIAN", 120).token();

        JwtService expiredClockService = createService(t0.plusSeconds(121));
        assertThatThrownBy(() -> expiredClockService.verifyAndParse(token))
                .isInstanceOf(JwtAuthenticationException.class)
                .satisfies(ex -> assertThat(((JwtAuthenticationException) ex).getErrorCode())
                        .isEqualTo("AUTH_TOKEN_EXPIRED"));
    }

    @Test
    void rejectsMismatchedIssuerAudienceOrDisallowedRoleInSignedToken() throws Exception {
        Instant now = Instant.parse("2026-06-01T12:00:00Z");
        JwtService service = createService(now);

        String wrongIssuerToken = signCustomPayload(Map.of(
                "sub", "alice.member",
                "role", "ROLE_MEMBER",
                "iss", "untrusted-issuer",
                "aud", TEST_AUDIENCE,
                "iat", now.getEpochSecond(),
                "exp", now.plusSeconds(600).getEpochSecond(),
                "jti", "id-1"
        ));
        assertThatThrownBy(() -> service.verifyAndParse(wrongIssuerToken))
                .isInstanceOf(JwtAuthenticationException.class)
                .hasMessageContaining("issuer");

        String wrongAudienceToken = signCustomPayload(Map.of(
                "sub", "alice.member",
                "role", "ROLE_MEMBER",
                "iss", TEST_ISSUER,
                "aud", "billing-api",
                "iat", now.getEpochSecond(),
                "exp", now.plusSeconds(600).getEpochSecond(),
                "jti", "id-aud"
        ));
        assertThatThrownBy(() -> service.verifyAndParse(wrongAudienceToken))
                .isInstanceOf(JwtAuthenticationException.class)
                .hasMessageContaining("audience");

        String disallowedRoleToken = signCustomPayload(Map.of(
                "sub", "alice.member",
                "role", "ROLE_ADMIN",
                "iss", TEST_ISSUER,
                "aud", TEST_AUDIENCE,
                "iat", now.getEpochSecond(),
                "exp", now.plusSeconds(600).getEpochSecond(),
                "jti", "id-2"
        ));
        assertThatThrownBy(() -> service.verifyAndParse(disallowedRoleToken))
                .isInstanceOf(JwtAuthenticationException.class)
                .hasMessageContaining("role");
    }

    @Test
    void enforcesUpfrontInputChecksOnTokenGeneration() {
        JwtService service = createService(Instant.parse("2026-06-01T12:00:00Z"));

        assertThatThrownBy(() -> service.generateToken("   ", "ROLE_MEMBER", 600))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> service.generateToken("alice", "ROLE_ADMIN", 600))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> service.generateToken("alice", "ROLE_MEMBER", 30))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void renewsTokenWhileBlockingMemberRoleEscalation() {
        Instant t0 = Instant.parse("2026-06-01T12:00:00Z");
        JwtService serviceT0 = createService(t0);
        String original = serviceT0.generateToken("alice.member", "ROLE_MEMBER", 300).token();
        JwtClaims claims = serviceT0.verifyAndParse(original);

        JwtService serviceT1 = createService(t0.plusSeconds(100));
        JwtService.JwtTokenResult renewed = serviceT1.renewToken(claims, null, 1800);
        JwtClaims renewedClaims = serviceT1.verifyAndParse(renewed.token());

        assertThat(renewedClaims.subject()).isEqualTo("alice.member");
        assertThat(renewedClaims.role()).isEqualTo("ROLE_MEMBER");
        assertThat(renewedClaims.audience()).isEqualTo(TEST_AUDIENCE);
        assertThat(renewedClaims.tokenId()).isNotEqualTo(claims.tokenId());
        assertThat(renewedClaims.expiresAt()).isEqualTo(t0.plusSeconds(1900));

        assertThatThrownBy(() -> serviceT1.renewToken(claims, "ROLE_LIBRARIAN", 1800))
                .isInstanceOf(AccessDeniedException.class);
    }

    private String signCustomPayload(Map<String, Object> payloadMap) throws Exception {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        String header = encoder.encodeToString(
                objectMapper.writeValueAsBytes(Map.of("alg", "HS256", "typ", "JWT"))
        );
        String payload = encoder.encodeToString(objectMapper.writeValueAsBytes(payloadMap));
        String input = header + "." + payload;

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(TEST_SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        String sig = encoder.encodeToString(mac.doFinal(input.getBytes(StandardCharsets.UTF_8)));
        return input + "." + sig;
    }
}
