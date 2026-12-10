package com.library.security.dto;

import com.library.security.validation.AllowedRole;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;

public record TokenRenewRequest(
        @AllowedRole
        String requestedRole,

        @Min(value = 60, message = "ttlSeconds must be at least 60.")
        @Max(value = 86400, message = "ttlSeconds must not exceed 86400.")
        Long ttlSeconds
) {}
