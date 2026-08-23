package com.gagan.cvescanner.dto;

public record ServiceResponse(
        Long serviceId,
        String host,
        int port,
        String protocol,
        String service,
        String vendor,
        String product,
        String version,
        int confidence,
        String cpe,
        String cpeStatus,
        String evidence
) {
}
