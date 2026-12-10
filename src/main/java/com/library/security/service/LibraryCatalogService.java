package com.library.security.service;

import com.library.security.dto.AuditSummaryResponse;
import com.library.security.dto.BookRequest;
import com.library.security.dto.BookResponse;
import com.library.security.dto.LoanRequest;
import com.library.security.dto.LoanResponse;
import com.library.security.exception.ResourceNotFoundException;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

@Service
public class LibraryCatalogService {

    private final Map<Long, BookRecord> books = new ConcurrentHashMap<>();
    private final Map<Long, LoanResponse> loans = new ConcurrentHashMap<>();
    private final AtomicLong bookSeq = new AtomicLong(0);
    private final AtomicLong loanSeq = new AtomicLong(0);
    private final Clock clock;

    public LibraryCatalogService(Clock clock) {
        this.clock = clock;
        seedInitialCatalog();
    }

    private void seedInitialCatalog() {
        createBook(new BookRequest("Distributed Systems Architecture", "Elena Rostova", "9780134190440", 4), "system");
        createBook(new BookRequest("Stateless API Security Patterns", "Marcus Vance", "9780134685991", 3), "system");
        createBook(new BookRequest("Applied Symmetric Cryptography", "Nadia Chen", "9780201633610", 2), "system");
    }

    public List<BookResponse> listBooks(int offset, int limit) {
        return books.values().stream()
                .sorted(Comparator.comparingLong(BookRecord::id))
                .skip(offset)
                .limit(limit)
                .map(BookRecord::toResponse)
                .toList();
    }

    public BookResponse getBook(long id) {
        BookRecord record = books.get(id);
        if (record == null) {
            throw new ResourceNotFoundException("Book " + id + " was not found.");
        }
        return record.toResponse();
    }

    public BookResponse createBook(BookRequest request, String addedBy) {
        long id = bookSeq.incrementAndGet();
        BookRecord record = new BookRecord(
                id,
                request.title().trim(),
                request.author().trim(),
                request.isbn().trim(),
                request.copies(),
                addedBy,
                Instant.now(clock)
        );
        books.put(id, record);
        return record.toResponse();
    }

    public void deleteBook(long id) {
        BookRecord removed = books.remove(id);
        if (removed == null) {
            throw new ResourceNotFoundException("Book " + id + " was not found.");
        }
    }

    public synchronized LoanResponse borrowBook(LoanRequest request, String borrower) {
        BookRecord existing = books.get(request.bookId());
        if (existing == null) {
            throw new ResourceNotFoundException("Book " + request.bookId() + " was not found.");
        }
        if (existing.copiesAvailable <= 0) {
            throw new IllegalStateException("No copies currently available for book " + request.bookId() + ".");
        }

        books.put(existing.id, existing.withDecrementedCopy());
        long loanId = loanSeq.incrementAndGet();
        Instant now = Instant.now(clock);
        LoanResponse loan = new LoanResponse(
                loanId,
                existing.id,
                existing.title,
                borrower,
                request.days(),
                now,
                now.plus(request.days(), ChronoUnit.DAYS)
        );
        loans.put(loanId, loan);
        return loan;
    }

    public AuditSummaryResponse getAuditSummary(String requestedBy) {
        int totalTitles = books.size();
        int totalCopies = books.values().stream().mapToInt(BookRecord::copiesAvailable).sum();
        return new AuditSummaryResponse(
                totalTitles,
                totalCopies,
                loans.size(),
                requestedBy,
                Instant.now(clock)
        );
    }

    private record BookRecord(
            long id,
            String title,
            String author,
            String isbn,
            int copiesAvailable,
            String addedBy,
            Instant createdAt
    ) {
        BookRecord withDecrementedCopy() {
            return new BookRecord(id, title, author, isbn, copiesAvailable - 1, addedBy, createdAt);
        }

        BookResponse toResponse() {
            return new BookResponse(id, title, author, isbn, copiesAvailable, addedBy, createdAt);
        }
    }
}
