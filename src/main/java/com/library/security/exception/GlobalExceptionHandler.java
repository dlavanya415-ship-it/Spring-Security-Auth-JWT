package com.library.security.exception;

import com.library.security.dto.ApiErrorResponse;
import com.library.security.dto.ApiErrorResponse.FieldViolation;
import com.library.security.security.CorrelationIdFilter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.ConstraintViolationException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;

import java.time.Instant;
import java.util.Comparator;
import java.util.List;

@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ApiErrorResponse> handleBodyValidation(
            MethodArgumentNotValidException ex,
            HttpServletRequest request
    ) {
        List<FieldViolation> violations = ex.getBindingResult().getFieldErrors().stream()
                .map(err -> new FieldViolation(err.getField(), err.getDefaultMessage()))
                .sorted(Comparator.comparing(FieldViolation::field))
                .toList();

        log.warn("Validation failed on {} {}: {} field violation(s)",
                request.getMethod(), request.getRequestURI(), violations.size());
        return buildError(HttpStatus.BAD_REQUEST, "VALIDATION_FAILED", "Input validation failed.", request, violations);
    }

    @ExceptionHandler(ConstraintViolationException.class)
    public ResponseEntity<ApiErrorResponse> handleParameterValidation(
            ConstraintViolationException ex,
            HttpServletRequest request
    ) {
        List<FieldViolation> violations = ex.getConstraintViolations().stream()
                .map(cv -> {
                    String path = cv.getPropertyPath().toString();
                    int dot = path.lastIndexOf('.');
                    String paramName = dot >= 0 ? path.substring(dot + 1) : path;
                    return new FieldViolation(paramName, cv.getMessage());
                })
                .sorted(Comparator.comparing(FieldViolation::field))
                .toList();

        log.warn("Parameter constraint violation on {} {}: {} violation(s)",
                request.getMethod(), request.getRequestURI(), violations.size());
        return buildError(HttpStatus.BAD_REQUEST, "PARAMETER_INVALID", "Request parameter validation failed.", request, violations);
    }

    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    public ResponseEntity<ApiErrorResponse> handleTypeMismatch(
            MethodArgumentTypeMismatchException ex,
            HttpServletRequest request
    ) {
        String field = ex.getName();
        log.warn("Type mismatch on {} {} param={}", request.getMethod(), request.getRequestURI(), field);
        return buildError(
                HttpStatus.BAD_REQUEST,
                "PARAMETER_TYPE_MISMATCH",
                "Invalid parameter format.",
                request,
                List.of(new FieldViolation(field, "Parameter '" + field + "' has an invalid type or format."))
        );
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<ApiErrorResponse> handleMalformedJson(
            HttpMessageNotReadableException ex,
            HttpServletRequest request
    ) {
        log.warn("Malformed JSON payload on {} {}", request.getMethod(), request.getRequestURI());
        return buildError(HttpStatus.BAD_REQUEST, "MALFORMED_JSON", "Malformed JSON request payload.", request, List.of());
    }

    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    public ResponseEntity<ApiErrorResponse> handleMethodNotAllowed(
            HttpRequestMethodNotSupportedException ex,
            HttpServletRequest request
    ) {
        log.warn("Method not allowed on {} {}", request.getMethod(), request.getRequestURI());
        return buildError(HttpStatus.METHOD_NOT_ALLOWED, "METHOD_NOT_ALLOWED", "HTTP method is not supported for this endpoint.", request, List.of());
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<ApiErrorResponse> handleIllegalArgument(
            IllegalArgumentException ex,
            HttpServletRequest request
    ) {
        log.warn("Illegal argument on {} {}: {}", request.getMethod(), request.getRequestURI(), ex.getMessage());
        return buildError(HttpStatus.BAD_REQUEST, "BAD_REQUEST", ex.getMessage(), request, List.of());
    }

    @ExceptionHandler(IllegalStateException.class)
    public ResponseEntity<ApiErrorResponse> handleIllegalState(
            IllegalStateException ex,
            HttpServletRequest request
    ) {
        log.warn("State conflict on {} {}: {}", request.getMethod(), request.getRequestURI(), ex.getMessage());
        return buildError(HttpStatus.CONFLICT, "RESOURCE_CONFLICT", ex.getMessage(), request, List.of());
    }

    @ExceptionHandler(ResourceNotFoundException.class)
    public ResponseEntity<ApiErrorResponse> handleNotFound(
            ResourceNotFoundException ex,
            HttpServletRequest request
    ) {
        log.info("Resource not found on {} {}: {}", request.getMethod(), request.getRequestURI(), ex.getMessage());
        return buildError(HttpStatus.NOT_FOUND, "RESOURCE_NOT_FOUND", ex.getMessage(), request, List.of());
    }

    // Re-throw Spring Security exceptions so RestAuthenticationEntryPoint (401) and RestAccessDeniedHandler (403) handle them.
    @ExceptionHandler({AccessDeniedException.class, AuthenticationException.class})
    public void rethrowSecurityExceptions(RuntimeException ex) {
        throw ex;
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ApiErrorResponse> handleUnexpectedException(
            Exception ex,
            HttpServletRequest request
    ) {
        String requestId = CorrelationIdFilter.resolveRequestId(request);
        log.error("Unhandled exception on {} {} requestId={}", request.getMethod(), request.getRequestURI(), requestId, ex);
        return buildError(
                HttpStatus.INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "An unexpected error occurred. Reference requestId " + requestId + " when reporting this issue.",
                request,
                List.of()
        );
    }

    private ResponseEntity<ApiErrorResponse> buildError(
            HttpStatus status,
            String code,
            String message,
            HttpServletRequest request,
            List<FieldViolation> violations
    ) {
        ApiErrorResponse body = new ApiErrorResponse(
                Instant.now(),
                status.value(),
                status.getReasonPhrase(),
                code,
                message,
                request.getRequestURI(),
                CorrelationIdFilter.resolveRequestId(request),
                violations
        );
        return ResponseEntity.status(status).body(body);
    }
}
