# Library Security & Stateless JWT Authentication (Spring Security 6)

A Level 4 Spring Boot 3.4 / Spring Security 6 reference implementation securing a Library Management System REST API with externalized JWT configuration, constant-time HMAC-SHA256 verification, role-based middleware (`ROLE_LIBRARIAN`, `ROLE_MEMBER`), correlation-ID structured error handling and logging, upfront input validation, and automated JUnit 5 + `MockMvc` tests.

---

## Architecture & Security Design Choices

### 1. Externalized Secrets & Environment Configuration (`JwtProperties`)
All JWT security parameters are externalized from code into `@Validated @ConfigurationProperties(prefix = "app.jwt")` (`JwtProperties`) and bound from environment variables in `src/main/resources/application.yml`:

| Property | Env Variable | Default | Validation / Rationale |
| :--- | :--- | :--- | :--- |
| `app.jwt.secret` | `JWT_SECRET` | *(empty in dev)* | Must be >= 32 bytes (256 bits) for HS256. Never hardcoded in source. |
| `app.jwt.require-configured-secret` | `JWT_REQUIRE_CONFIGURED_SECRET` | `false` (`true` in `prod`) | Fail-fast startup check in `application-prod.yml` so production never boots without an explicit `JWT_SECRET`. In local dev/tests when omitted, `JwtService` generates an ephemeral 256-bit `SecureRandom` key at startup. |
| `app.jwt.issuer` | `JWT_ISSUER` | `library-auth-service` | `@NotBlank`; verified against incoming `iss` claims. |
| `app.jwt.audience` | `JWT_AUDIENCE` | `library-api` | `@NotBlank`; verified against incoming `aud` claims to prevent cross-service token replay. |
| `app.jwt.expiration-seconds` | `JWT_EXPIRATION_SECONDS` | `3600` | `@Min(60) @Max(86400)`; bounds default token lifetime. |
| `app.jwt.clock-skew-seconds` | `JWT_CLOCK_SKEW_SECONDS` | `30` | `@Min(0) @Max(300)`; bounded tolerance for `iat`/`nbf` checks. |
| `app.jwt.max-token-length` | `JWT_MAX_TOKEN_LENGTH` | `4096` | `@Min(256) @Max(16384)`; prevents oversized header parsing DoS. |

### 2. Structured Error Handling, Correlation IDs & Safe Logging
- **Request Correlation (`CorrelationIdFilter`)**: Runs at `Ordered.HIGHEST_PRECEDENCE`. Accepts a safe incoming `X-Request-Id` (`^[a-zA-Z0-9._-]{8,64}$`) or mints a fresh `UUID`, binds it to SLF4J `MDC` (`requestId`) for every log line, echoes `X-Request-Id` on every response, and clears `MDC` in `finally`.
- **Uniform Error Envelope (`ApiErrorResponse`)**: Every `400`, `401`, `403`, `404`, `405`, `409`, and `500` error returns the same schema:
  ```json
  {
    "timestamp": "2026-12-10T12:00:00Z",
    "status": 401,
    "error": "Unauthorized",
    "code": "AUTH_TOKEN_EXPIRED",
    "message": "JWT token has expired.",
    "path": "/api/books",
    "requestId": "trace-req-2026-01",
    "violations": []
  }
  ```
- **Spring Security vs. MVC Exception Boundary**:
  - `RestAuthenticationEntryPoint` (`401`) and `RestAccessDeniedHandler` (`403`) emit structured `ApiErrorResponse` JSON with machine-readable codes (`AUTH_REQUIRED`, `AUTH_SCHEME_INVALID`, `AUTH_TOKEN_EXPIRED`, `AUTH_SIGNATURE_INVALID`, `AUTH_ALGORITHM_UNSUPPORTED`, `AUTH_CLAIM_INVALID`, `AUTH_FORBIDDEN`).
  - `GlobalExceptionHandler` explicitly rethrows `AccessDeniedException` and `AuthenticationException` so `@RestControllerAdvice` never masks `401`/`403` as `500`.
  - Unexpected exceptions hit `GlobalExceptionHandler.handleUnexpectedException`, logging the full stack trace server-side with `requestId` while returning a generic `500 INTERNAL_ERROR` response (`server.error.include-message=never`, `include-stacktrace=never`).
- **Token-Redacted Security Logging**: Logs record `jti`, `subject`, `role`, `requestId`, method, path, and failure code, **never** raw `Authorization` headers, JWT strings, or signing secrets.

### 3. Stateless Session Policy & Constant-Time HMAC (`SecurityConfig`, `JwtService`, `JwtAuthFilter`)
- **`SessionCreationPolicy.STATELESS`**: Zero `HttpSession` state; CSRF disabled solely because no session or auth cookies are used.
- **Default-Deny URL Rules + `@PreAuthorize`**: `/api/auth/token` and `/api/health` are `permitAll()`, `/api/**` requires `.authenticated()`, and `anyRequest().denyAll()`. Method-level `@PreAuthorize` enforces `ROLE_MEMBER` and `ROLE_LIBRARIAN`.
- **Algorithm Pinning & Constant-Time Verification**: Rejects anything other than `alg == "HS256"` and `typ == "JWT"` (blocking `alg: none`), and verifies HMAC-SHA256 via `MessageDigest.isEqual` *before* trusting payload claims (`iss`, `aud`, `sub`, `role`, `iat`, `nbf`, `exp`, `jti`).
- **Token Renewal Guard (`POST /api/auth/renew`)**: Requires a valid unexpired token, enforces `TokenRenewRequest` validation, blocks `ROLE_MEMBER` from escalating to `ROLE_LIBRARIAN` (`403 AUTH_FORBIDDEN`), and mints a fresh `jti` and `exp`.

### 4. Upfront Input Validation
- **DTOs (`@Valid`)**: `TokenRequest`, `TokenRenewRequest`, `BookRequest`, and `LoanRequest` enforce `@NotBlank`, `@Size`, `@Pattern`, `@AllowedRole`, and `@Min`/`@Max` bounds.
- **Path & Query Parameters (`@Validated`)**: `LibraryController` enforces `@Min`/`@Max` bounds on `id` (`1..100000`), `offset` (`0..1000`), and `limit` (`1..100`).

---

## Endpoint Access Matrix

| Method & Path | Auth Required | Allowed Roles | Success Status |
| :--- | :--- | :--- | :--- |
| `POST /api/auth/token` | Public | `ROLE_MEMBER` or `ROLE_LIBRARIAN` in body | `200 OK` |
| `POST /api/auth/renew` | Bearer JWT | `ROLE_MEMBER`, `ROLE_LIBRARIAN` (no escalation) | `200 OK` |
| `GET /api/auth/claims` | Bearer JWT | `ROLE_MEMBER`, `ROLE_LIBRARIAN` | `200 OK` |
| `GET /api/books` | Bearer JWT | `ROLE_MEMBER`, `ROLE_LIBRARIAN` | `200 OK` |
| `GET /api/books/{id}` | Bearer JWT | `ROLE_MEMBER`, `ROLE_LIBRARIAN` | `200 OK` |
| `POST /api/loans` | Bearer JWT | `ROLE_MEMBER`, `ROLE_LIBRARIAN` | `201 Created` |
| `POST /api/books` | Bearer JWT | `ROLE_LIBRARIAN` | `201 Created` |
| `DELETE /api/books/{id}` | Bearer JWT | `ROLE_LIBRARIAN` | `200 OK` |
| `GET /api/admin/audit-summary` | Bearer JWT | `ROLE_LIBRARIAN` | `200 OK` |

---

## Prerequisites

- **Java Development Kit (JDK)**: Java 21+
- **Apache Maven**: Maven 3.9+

---

## Running Automated Tests (`mvn test`)

```bash
mvn test
```

Test suites included:
- `JwtServiceTest`: externalized secret enforcement (`requireConfiguredSecret` + 32-byte minimum), HS256 generation/verification, `iss`/`aud`/`sub`/`role`/`exp` checks, constant-time tamper rejection, `alg: none` blocking, and renewal escalation guard.
- `AuthControllerMockMvcTest`: token issuance validation (`400`), renewal (`200`), expired/missing renewal (`401`), member escalation block (`403`), and librarian downgrade (`200`).
- `LibrarySecurityMockMvcTest`: `401` on missing/tampered/expired/wrong-issuer tokens, `403` on member calls to librarian routes, `200`/`201` authorized flows, and `400` on out-of-range parameters and invalid payloads.
- `ExternalizedConfigAndErrorHandlingTest`: binds custom `app.jwt.*` overrides, verifies `X-Request-Id` propagation and header-injection sanitization, and checks structured `404`/`405`/`400` error envelopes.

---

## Running the Spring Boot Application (`mvn spring-boot:run`)

### Development Mode (ephemeral key if `JWT_SECRET` omitted)

```bash
mvn spring-boot:run
```

### Production Mode (strict externalized secret required)

```bash
export SPRING_PROFILES_ACTIVE=prod
export JWT_SECRET="replace-with-a-strong-32-byte-or-longer-secret-key!"
export JWT_ISSUER="library-auth-service"
export JWT_AUDIENCE="library-api"
export JWT_EXPIRATION_SECONDS=3600
export JWT_CLOCK_SKEW_SECONDS=30
export JWT_MAX_TOKEN_LENGTH=4096

mvn spring-boot:run
```
