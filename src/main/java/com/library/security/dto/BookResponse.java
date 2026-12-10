package com.library.security.dto;

import java.time.Instant;

public record BookResponse(
        long id,
        String title,
        String author,
        String isbn,
        int copiesAvailable,
        String addedBy,
        Instant createdAt
) {}
