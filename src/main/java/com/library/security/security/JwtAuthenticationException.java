package com.library.security.security;

public class JwtAuthenticationException extends RuntimeException {

    private final String errorCode;

    public JwtAuthenticationException(String message) {
        this("AUTH_TOKEN_INVALID", message);
    }

    public JwtAuthenticationException(String errorCode, String message) {
        super(message);
        this.errorCode = errorCode;
    }

    public JwtAuthenticationException(String errorCode, String message, Throwable cause) {
        super(message, cause);
        this.errorCode = errorCode;
    }

    public String getErrorCode() {
        return errorCode;
    }
}
