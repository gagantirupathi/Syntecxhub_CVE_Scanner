package com.gagan.cvescanner.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 20)
public class ScanRateLimitFilter extends OncePerRequestFilter {

    private final int requestsPerMinute;
    private final Map<String, Deque<Long>> requests = new ConcurrentHashMap<>();

    public ScanRateLimitFilter(ScannerProperties properties) {
        this.requestsPerMinute = properties.getScanRequestsPerMinute();
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !("POST".equalsIgnoreCase(request.getMethod())
                && "/api/scans".equals(request.getRequestURI()));
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        String key = request.getRemoteAddr();
        long now = System.currentTimeMillis();
        long cutoff = now - 60_000L;
        Deque<Long> bucket = requests.computeIfAbsent(key, ignored -> new ArrayDeque<>());

        boolean allowed;
        synchronized (bucket) {
            while (!bucket.isEmpty() && bucket.peekFirst() < cutoff) {
                bucket.removeFirst();
            }
            allowed = bucket.size() < requestsPerMinute;
            if (allowed) {
                bucket.addLast(now);
            }
        }

        if (!allowed) {
            response.setStatus(429);
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.setCharacterEncoding("UTF-8");
            response.getWriter().write("{\"timestamp\":\"" + Instant.now()
                    + "\",\"status\":429,\"error\":\"Too Many Requests\","
                    + "\"message\":\"Scan request rate limit exceeded\"}");
            return;
        }
        filterChain.doFilter(request, response);
    }
}
