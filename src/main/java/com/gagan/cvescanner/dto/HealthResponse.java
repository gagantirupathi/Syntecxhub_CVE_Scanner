package com.gagan.cvescanner.dto;

import java.time.Instant;

public record HealthResponse(
        String status,
        String application,
        String safetyNotice,
        Instant timestamp
) {
}
