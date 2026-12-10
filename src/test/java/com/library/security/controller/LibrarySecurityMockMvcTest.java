package com.library.security.controller;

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

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "app.jwt.secret=mockmvc-library-hmac-secret-key-32-bytes!",
        "app.jwt.issuer=library-auth-service",
        "app.jwt.expiration-seconds=3600"
})
class LibrarySecurityMockMvcTest {

    private static final String TEST_SECRET = "mockmvc-library-hmac-secret-key-32-bytes!";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void returns401WhenUnauthenticatedOnProtectedEndpoints() throws Exception {
        mockMvc.perform(get("/api/books"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401));

        mockMvc.perform(post("/api/books")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "title": "Zero Trust Systems",
                                  "author": "A. Rivera",
                                  "isbn": "9780134190440",
                                  "copies": 2
                                }
                                """))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401));

        mockMvc.perform(get("/api/admin/audit-summary"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void returns401ForTamperedExpiredOrInvalidClaimTokens() throws Exception {
        String validMember = obtainToken("reader.one", "ROLE_MEMBER");
        String tampered = validMember.substring(0, validMember.length() - 2) + "xx";

        mockMvc.perform(get("/api/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + tampered))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401));

        String wrongIssuer = signCustomToken(
                "reader.one",
                "ROLE_MEMBER",
                "rogue-issuer",
                Instant.now().minusSeconds(30),
                Instant.now().plusSeconds(600)
        );
        mockMvc.perform(get("/api/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + wrongIssuer))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value(org.hamcrest.Matchers.containsString("issuer")));

        String expired = signCustomToken(
                "reader.one",
                "ROLE_MEMBER",
                "library-auth-service",
                Instant.now().minusSeconds(500),
                Instant.now().minusSeconds(10)
        );
        mockMvc.perform(get("/api/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + expired))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value(org.hamcrest.Matchers.containsString("expired")));
    }

    @Test
    void enforcesRoleMiddlewareForMemberAndLibrarian() throws Exception {
        String memberToken = obtainToken("maya.member", "ROLE_MEMBER");
        String librarianToken = obtainToken("leo.librarian", "ROLE_LIBRARIAN");

        // Member can list books (200) and borrow books (201)
        mockMvc.perform(get("/api/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + memberToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isArray());

        mockMvc.perform(post("/api/loans")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + memberToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "bookId": 1,
                                  "days": 14
                                }
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.borrower").value("maya.member"));

        // Member gets 403 on librarian-only endpoints
        mockMvc.perform(post("/api/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + memberToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "title": "Unauthorized Book",
                                  "author": "Maya",
                                  "isbn": "9780134190440",
                                  "copies": 1
                                }
                                """))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status").value(403));

        mockMvc.perform(delete("/api/books/1")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + memberToken))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/admin/audit-summary")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + memberToken))
                .andExpect(status().isForbidden());

        // Librarian succeeds on create (201), audit summary (200), and delete (200)
        MvcResult created = mockMvc.perform(post("/api/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "title": "Zero Trust Network Engineering",
                                  "author": "Devon Brooks",
                                  "isbn": "9780134190999",
                                  "copies": 5
                                }
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.addedBy").value("leo.librarian"))
                .andReturn();

        long createdId = objectMapper.readTree(created.getResponse().getContentAsString()).get("id").asLong();

        mockMvc.perform(get("/api/admin/audit-summary")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.requestedBy").value("leo.librarian"));

        mockMvc.perform(delete("/api/books/" + createdId)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deleted").value(true));
    }

    @Test
    void rejectsInvalidPayloadsAndOutOfRangeParametersWith400() throws Exception {
        String librarianToken = obtainToken("leo.librarian", "ROLE_LIBRARIAN");

        // Invalid book payload (blank title, bad ISBN, copies > 500)
        mockMvc.perform(post("/api/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "title": "",
                                  "author": "A",
                                  "isbn": "123",
                                  "copies": 900
                                }
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value(400))
                .andExpect(jsonPath("$.violations.length()").value(4));

        // Out-of-range path parameter (id = 0 and id = 100001)
        mockMvc.perform(get("/api/books/0")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.violations[0].field").value("id"));

        mockMvc.perform(get("/api/books/100001")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.violations[0].field").value("id"));

        // Out-of-range query parameters
        mockMvc.perform(get("/api/books?offset=-1&limit=250")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.violations.length()").value(2));
    }

    private String obtainToken(String username, String role) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", username,
                                "role", role
                        ))))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(result.getResponse().getContentAsString()).get("token").asText();
    }

    private String signCustomToken(String subject, String role, String issuer, Instant iat, Instant exp) throws Exception {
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
                        "jti", "custom-jti"
                ))
        );
        String input = header + "." + payload;
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(TEST_SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        String sig = encoder.encodeToString(mac.doFinal(input.getBytes(StandardCharsets.UTF_8)));
        return input + "." + sig;
    }
}
