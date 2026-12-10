package com.library.security.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.library.security.security.CorrelationIdFilter;
import com.library.security.security.JwtProperties;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "app.jwt.secret=externalized-config-test-secret-32-bytes-minimum!",
        "app.jwt.require-configured-secret=true",
        "app.jwt.issuer=custom-library-issuer",
        "app.jwt.audience=custom-library-audience",
        "app.jwt.expiration-seconds=1800",
        "app.jwt.clock-skew-seconds=15",
        "app.jwt.max-token-length=2048"
})
class ExternalizedConfigAndErrorHandlingTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private JwtProperties jwtProperties;

    @Test
    void bindsExternalizedJwtPropertiesFromEnvironmentOverrides() {
        assertThat(jwtProperties.isRequireConfiguredSecret()).isTrue();
        assertThat(jwtProperties.getIssuer()).isEqualTo("custom-library-issuer");
        assertThat(jwtProperties.getAudience()).isEqualTo("custom-library-audience");
        assertThat(jwtProperties.getExpirationSeconds()).isEqualTo(1800L);
        assertThat(jwtProperties.getClockSkewSeconds()).isEqualTo(15L);
        assertThat(jwtProperties.getMaxTokenLength()).isEqualTo(2048);
    }

    @Test
    void propagatesSafeCorrelationIdAndReplacesUnsafeHeaderValues() throws Exception {
        mockMvc.perform(get("/api/books")
                        .header(CorrelationIdFilter.REQUEST_ID_HEADER, "trace-req-2026-01"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(CorrelationIdFilter.REQUEST_ID_HEADER, "trace-req-2026-01"))
                .andExpect(jsonPath("$.requestId").value("trace-req-2026-01"))
                .andExpect(jsonPath("$.code").value("AUTH_REQUIRED"));

        MvcResult sanitized = mockMvc.perform(get("/api/books")
                        .header(CorrelationIdFilter.REQUEST_ID_HEADER, "bad\r\nheader<>!"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().exists(CorrelationIdFilter.REQUEST_ID_HEADER))
                .andExpect(jsonPath("$.requestId").isNotEmpty())
                .andReturn();

        String returnedId = sanitized.getResponse().getHeader(CorrelationIdFilter.REQUEST_ID_HEADER);
        assertThat(returnedId).isNotEqualTo("bad\r\nheader<>!");
    }

    @Test
    void returnsStructuredJsonFor404405AndMalformedJson() throws Exception {
        String memberToken = obtainToken("claire.member", "ROLE_MEMBER");

        mockMvc.perform(get("/api/books/99999")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + memberToken))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.status").value(404))
                .andExpect(jsonPath("$.code").value("RESOURCE_NOT_FOUND"))
                .andExpect(jsonPath("$.requestId").isNotEmpty())
                .andExpect(jsonPath("$.path").value("/api/books/99999"));

        mockMvc.perform(put("/api/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + memberToken))
                .andExpect(status().isMethodNotAllowed())
                .andExpect(jsonPath("$.status").value(405))
                .andExpect(jsonPath("$.code").value("METHOD_NOT_ALLOWED"));

        mockMvc.perform(post("/api/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{broken-json"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value(400))
                .andExpect(jsonPath("$.code").value("MALFORMED_JSON"));
    }

    @Test
    void issuedClaimsReflectExternalizedIssuerAndAudience() throws Exception {
        String token = obtainToken("claire.member", "ROLE_MEMBER");

        mockMvc.perform(get("/api/auth/claims")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.issuer").value("custom-library-issuer"))
                .andExpect(jsonPath("$.audience").value("custom-library-audience"));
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
}
