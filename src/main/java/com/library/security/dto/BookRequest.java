package com.library.security.dto;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record BookRequest(
        @NotBlank(message = "Book title is required.")
        @Size(min = 1, max = 120, message = "Title must be between 1 and 120 characters.")
        String title,

        @NotBlank(message = "Author name is required.")
        @Size(min = 2, max = 80, message = "Author must be between 2 and 80 characters.")
        String author,

        @NotBlank(message = "ISBN is required.")
        @Pattern(regexp = "^(?:\\d{10}|\\d{13})$", message = "ISBN must be a 10- or 13-digit number.")
        String isbn,

        @Min(value = 1, message = "Copies must be at least 1.")
        @Max(value = 500, message = "Copies must not exceed 500.")
        int copies
) {}
