package com.gagan.cvescanner.dto;

import com.gagan.cvescanner.model.ScanStatus;

import java.time.Instant;

public record ScanResponse(
        Long scanId,
        String target,
        ScanStatus status,
        Instant startedAt,
        Instant completedAt,
        int discoveredServiceCount,
        int vulnerabilityCount,
        String message
) {
}
