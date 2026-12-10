package com.library.security.controller;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "app.jwt.secret=mockmvc-test-hmac-secret-key-at-least-32-bytes!",
        "app.jwt.issuer=library-auth-service",
        "app.jwt.expiration-seconds=3600"
})
class AuthControllerMockMvcTest {

    private static final String TEST_SECRET = "mockmvc-test-hmac-secret-key-at-least-32-bytes!";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void issuesValidTokenForAllowedRoles() throws Exception {
        mockMvc.perform(post("/api/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "username": "claire.librarian",
                                  "role": "ROLE_LIBRARIAN",
                                  "ttlSeconds": 1200
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.subject").value("claire.librarian"))
                .andExpect(jsonPath("$.role").value("ROLE_LIBRARIAN"))
                .andExpect(jsonPath("$.token").isNotEmpty());
    }

    @Test
    void rejectsBlankUsernameInvalidRoleAndOutOfRangeTtl() throws Exception {
        mockMvc.perform(post("/api/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "username": "   ",
                                  "role": "ROLE_ADMIN",
                                  "ttlSeconds": 10
                                }
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value(400))
                .andExpect(jsonPath("$.violations").isArray())
                .andExpect(jsonPath("$.violations.length()").value(org.hamcrest.Matchers.greaterThanOrEqualTo(3)));
    }

    @Test
    void rejectsShortOrUnsafeUsernamePattern() throws Exception {
        mockMvc.perform(post("/api/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "username": "a!",
                                  "role": "ROLE_MEMBER"
                                }
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value(400));
    }

    @Test
    void renewsValidMemberTokenWithFreshJtiAndExpiration() throws Exception {
        String memberToken = issueToken("member.user", "ROLE_MEMBER");

        MvcResult renewResult = mockMvc.perform(post("/api/auth/renew")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + memberToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "ttlSeconds": 1800
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.subject").value("member.user"))
                .andExpect(jsonPath("$.role").value("ROLE_MEMBER"))
                .andReturn();

        JsonNode body = objectMapper.readTree(renewResult.getResponse().getContentAsString());
        String renewedToken = body.get("token").asText();
        assertThat(renewedToken).isNotBlank().isNotEqualTo(memberToken);

        mockMvc.perform(get("/api/auth/claims")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + renewedToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.subject").value("member.user"))
                .andExpect(jsonPath("$.role").value("ROLE_MEMBER"))
                .andExpect(jsonPath("$.issuer").value("library-auth-service"))
                .andExpect(jsonPath("$.audience").value("library-api"));
    }

    @Test
    void blocksMemberFromEscalatingRoleDuringRenewal() throws Exception {
        String memberToken = issueToken("member.user", "ROLE_MEMBER");

        mockMvc.perform(post("/api/auth/renew")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + memberToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "requestedRole": "ROLE_LIBRARIAN",
                                  "ttlSeconds": 1800
                                }
                                """))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status").value(403))
                .andExpect(jsonPath("$.code").value("AUTH_FORBIDDEN"))
                .andExpect(jsonPath("$.requestId").isNotEmpty());
    }

    @Test
    void allowsLibrarianToRenewOrDowngradeRole() throws Exception {
        String librarianToken = issueToken("head.librarian", "ROLE_LIBRARIAN");

        mockMvc.perform(post("/api/auth/renew")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "requestedRole": "ROLE_MEMBER",
                                  "ttlSeconds": 900
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.subject").value("head.librarian"))
                .andExpect(jsonPath("$.role").value("ROLE_MEMBER"));
    }

    @Test
    void rejectsRenewalWhenUnauthenticatedExpiredOrInvalidInput() throws Exception {
        mockMvc.perform(post("/api/auth/renew"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.code").value("AUTH_REQUIRED"));

        String expiredToken = signToken(
                "member.user",
                "ROLE_MEMBER",
                "library-auth-service",
                Instant.now().minusSeconds(600),
                Instant.now().minusSeconds(60)
        );
        mockMvc.perform(post("/api/auth/renew")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + expiredToken))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.code").value("AUTH_TOKEN_EXPIRED"))
                .andExpect(jsonPath("$.message").value(org.hamcrest.Matchers.containsString("expired")));

        String memberToken = issueToken("member.user", "ROLE_MEMBER");
        mockMvc.perform(post("/api/auth/renew")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + memberToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "requestedRole": "ROLE_SUPERUSER",
                                  "ttlSeconds": 5
                                }
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value(400))
                .andExpect(jsonPath("$.code").value("VALIDATION_FAILED"));
    }

    private String issueToken(String username, String role) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", username,
                                "role", role,
                                "ttlSeconds", 1200
                        ))))
                .andExpect(status().isOk())
                .andReturn();

        return objectMapper.readTree(result.getResponse().getContentAsString()).get("token").asText();
    }

    private String signToken(String subject, String role, String issuer, Instant iat, Instant exp) throws Exception {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        String header = encoder.encodeToString(
                objectMapper.writeValueAsBytes(Map.of("alg", "HS256", "typ", "JWT"))
        );
        String payload = encoder.encodeToString(
                objectMapper.writeValueAsBytes(Map.of(
                        "sub", subject,
                        "role", role,
                        "iss", issuer,
                        "aud", "library-api",
                        "iat", iat.getEpochSecond(),
                        "exp", exp.getEpochSecond(),
                        "jti", "test-jti-1"
                ))
        );
        String input = header + "." + payload;
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(TEST_SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        String sig = encoder.encodeToString(mac.doFinal(input.getBytes(StandardCharsets.UTF_8)));
        return input + "." + sig;
    }
}
