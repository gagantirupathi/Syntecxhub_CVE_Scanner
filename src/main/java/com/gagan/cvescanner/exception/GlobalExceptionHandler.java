package com.gagan.cvescanner.exception;

import com.gagan.cvescanner.dto.ApiError;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.ConstraintViolationException;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.servlet.resource.NoResourceFoundException;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

@RestControllerAdvice
public class GlobalExceptionHandler {

    @ExceptionHandler(InvalidTargetException.class)
    public ResponseEntity<ApiError> invalidTarget(InvalidTargetException exception, HttpServletRequest request) {
        return error(HttpStatus.BAD_REQUEST, "Invalid Target", exception.getMessage(), request, Map.of());
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ApiError> validation(MethodArgumentNotValidException exception, HttpServletRequest request) {
        Map<String, String> fields = new LinkedHashMap<>();
        exception.getBindingResult().getFieldErrors()
                .forEach(error -> fields.putIfAbsent(error.getField(), error.getDefaultMessage()));
        exception.getBindingResult().getGlobalErrors()
                .forEach(error -> fields.putIfAbsent(error.getObjectName(), error.getDefaultMessage()));
        return error(HttpStatus.BAD_REQUEST, "Validation Failed", "Request validation failed", request, fields);
    }

    @ExceptionHandler({ConstraintViolationException.class, HttpMessageNotReadableException.class})
    public ResponseEntity<ApiError> malformed(Exception exception, HttpServletRequest request) {
        return error(HttpStatus.BAD_REQUEST, "Malformed Request", "Request body or parameters are invalid", request, Map.of());
    }

    @ExceptionHandler({ResourceNotFoundException.class, NoResourceFoundException.class})
    public ResponseEntity<ApiError> notFound(Exception exception, HttpServletRequest request) {
        return error(HttpStatus.NOT_FOUND, "Not Found", exception.getMessage(), request, Map.of());
    }

    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    public ResponseEntity<ApiError> invalidParameter(MethodArgumentTypeMismatchException exception, HttpServletRequest request) {
        return error(HttpStatus.BAD_REQUEST, "Invalid Parameter", "A path or query parameter has an invalid type", request, Map.of());
    }

    @ExceptionHandler(ScanException.class)
    public ResponseEntity<ApiError> scan(ScanException exception, HttpServletRequest request) {
        return error(HttpStatus.INTERNAL_SERVER_ERROR, "Scan Error", exception.getMessage(), request, Map.of());
    }

    @ExceptionHandler(NvdApiException.class)
    public ResponseEntity<ApiError> nvd(NvdApiException exception, HttpServletRequest request) {
        return error(HttpStatus.SERVICE_UNAVAILABLE, "NVD API Unavailable", exception.getMessage(), request, Map.of());
    }

    @ExceptionHandler({SocketTimeoutException.class, UnknownHostException.class})
    public ResponseEntity<ApiError> network(Exception exception, HttpServletRequest request) {
        return error(HttpStatus.GATEWAY_TIMEOUT, "Network Error", "A safe network operation timed out or failed", request, Map.of());
    }

    @ExceptionHandler(DataAccessException.class)
    public ResponseEntity<ApiError> database(DataAccessException exception, HttpServletRequest request) {
        return error(HttpStatus.SERVICE_UNAVAILABLE, "Database Error", "The database operation could not be completed", request, Map.of());
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ApiError> unexpected(Exception exception, HttpServletRequest request) {
        return error(HttpStatus.INTERNAL_SERVER_ERROR, "Internal Error", "An unexpected error occurred", request, Map.of());
    }

    private static ResponseEntity<ApiError> error(
            HttpStatus status,
            String title,
            String message,
            HttpServletRequest request,
            Map<String, String> validation
    ) {
        return ResponseEntity.status(status).body(new ApiError(
                Instant.now(), status.value(), title, message, request.getRequestURI(), validation
        ));
    }
}
