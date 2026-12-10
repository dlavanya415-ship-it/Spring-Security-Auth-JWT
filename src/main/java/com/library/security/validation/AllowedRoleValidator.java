package com.library.security.validation;

import com.library.security.security.JwtClaims;
import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

public class AllowedRoleValidator implements ConstraintValidator<AllowedRole, String> {

    @Override
    public boolean isValid(String value, ConstraintValidatorContext context) {
        if (value == null || value.isBlank()) {
            // @NotBlank handles missing/blank values cleanly without duplicate messages
            return true;
        }
        return JwtClaims.ALLOWED_ROLES.contains(value);
    }
}
