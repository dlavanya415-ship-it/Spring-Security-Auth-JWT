package com.library.security.security;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "app.jwt")
public class JwtProperties {

    private String secret = "";

    private boolean requireConfiguredSecret = false;

    @NotBlank(message = "app.jwt.issuer must not be blank.")
    private String issuer = "library-auth-service";

    @NotBlank(message = "app.jwt.audience must not be blank.")
    private String audience = "library-api";

    @Min(value = 60, message = "app.jwt.expiration-seconds must be >= 60.")
    @Max(value = 86400, message = "app.jwt.expiration-seconds must be <= 86400.")
    private long expirationSeconds = 3600;

    @Min(value = 0, message = "app.jwt.clock-skew-seconds must be >= 0.")
    @Max(value = 300, message = "app.jwt.clock-skew-seconds must be <= 300.")
    private long clockSkewSeconds = 30;

    @Min(value = 256, message = "app.jwt.max-token-length must be >= 256.")
    @Max(value = 16384, message = "app.jwt.max-token-length must be <= 16384.")
    private int maxTokenLength = 4096;

    public String getSecret() {
        return secret;
    }

    public void setSecret(String secret) {
        this.secret = secret;
    }

    public boolean isRequireConfiguredSecret() {
        return requireConfiguredSecret;
    }

    public void setRequireConfiguredSecret(boolean requireConfiguredSecret) {
        this.requireConfiguredSecret = requireConfiguredSecret;
    }

    public String getIssuer() {
        return issuer;
    }

    public void setIssuer(String issuer) {
        this.issuer = issuer;
    }

    public String getAudience() {
        return audience;
    }

    public void setAudience(String audience) {
        this.audience = audience;
    }

    public long getExpirationSeconds() {
        return expirationSeconds;
    }

    public void setExpirationSeconds(long expirationSeconds) {
        this.expirationSeconds = expirationSeconds;
    }

    public long getClockSkewSeconds() {
        return clockSkewSeconds;
    }

    public void setClockSkewSeconds(long clockSkewSeconds) {
        this.clockSkewSeconds = clockSkewSeconds;
    }

    public int getMaxTokenLength() {
        return maxTokenLength;
    }

    public void setMaxTokenLength(int maxTokenLength) {
        this.maxTokenLength = maxTokenLength;
    }
}
