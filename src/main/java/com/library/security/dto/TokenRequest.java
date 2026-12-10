package com.library.security.dto;

import com.library.security.validation.AllowedRole;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record TokenRequest(
        @NotBlank(message = "Username is required.")
        @Size(min = 3, max = 64, message = "Username must be between 3 and 64 characters.")
        @Pattern(
                regexp = "^[a-zA-Z0-9._-]+$",
                message = "Username may only contain letters, numbers, '.', '_', or '-'."
        )
        String username,

        @NotBlank(message = "Role is required.")
        @AllowedRole
        String role,

        @Min(value = 60, message = "ttlSeconds must be at least 60.")
        @Max(value = 86400, message = "ttlSeconds must not exceed 86400.")
        Long ttlSeconds
) {}
