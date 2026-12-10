package com.library.security.controller;

import com.library.security.dto.AuditSummaryResponse;
import com.library.security.dto.BookRequest;
import com.library.security.dto.BookResponse;
import com.library.security.dto.LoanRequest;
import com.library.security.dto.LoanResponse;
import com.library.security.service.LibraryCatalogService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api")
@Validated
public class LibraryController {

    private final LibraryCatalogService catalogService;

    public LibraryController(LibraryCatalogService catalogService) {
        this.catalogService = catalogService;
    }

    @GetMapping("/books")
    @PreAuthorize("hasAnyRole('MEMBER', 'LIBRARIAN')")
    public ResponseEntity<List<BookResponse>> listBooks(
            @RequestParam(defaultValue = "0") @Min(value = 0, message = "offset must be >= 0.") @Max(value = 1000, message = "offset must be <= 1000.") int offset,
            @RequestParam(defaultValue = "20") @Min(value = 1, message = "limit must be >= 1.") @Max(value = 100, message = "limit must be <= 100.") int limit
    ) {
        return ResponseEntity.ok(catalogService.listBooks(offset, limit));
    }

    @GetMapping("/books/{id}")
    @PreAuthorize("hasAnyRole('MEMBER', 'LIBRARIAN')")
    public ResponseEntity<BookResponse> getBook(
            @PathVariable @Min(value = 1, message = "id must be >= 1.") @Max(value = 100000, message = "id must be <= 100000.") long id
    ) {
        return ResponseEntity.ok(catalogService.getBook(id));
    }

    @PostMapping("/books")
    @PreAuthorize("hasRole('LIBRARIAN')")
    public ResponseEntity<BookResponse> createBook(
            @Valid @RequestBody BookRequest request,
            Authentication authentication
    ) {
        BookResponse created = catalogService.createBook(request, authentication.getName());
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @DeleteMapping("/books/{id}")
    @PreAuthorize("hasRole('LIBRARIAN')")
    public ResponseEntity<Map<String, Object>> deleteBook(
            @PathVariable @Min(value = 1, message = "id must be >= 1.") @Max(value = 100000, message = "id must be <= 100000.") long id
    ) {
        catalogService.deleteBook(id);
        return ResponseEntity.ok(Map.of("deleted", true, "bookId", id));
    }

    @PostMapping("/loans")
    @PreAuthorize("hasAnyRole('MEMBER', 'LIBRARIAN')")
    public ResponseEntity<LoanResponse> borrowBook(
            @Valid @RequestBody LoanRequest request,
            Authentication authentication
    ) {
        LoanResponse loan = catalogService.borrowBook(request, authentication.getName());
        return ResponseEntity.status(HttpStatus.CREATED).body(loan);
    }

    @GetMapping("/admin/audit-summary")
    @PreAuthorize("hasRole('LIBRARIAN')")
    public ResponseEntity<AuditSummaryResponse> auditSummary(Authentication authentication) {
        return ResponseEntity.ok(catalogService.getAuditSummary(authentication.getName()));
    }
}
