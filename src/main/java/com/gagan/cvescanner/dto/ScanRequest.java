package com.gagan.cvescanner.dto;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Size;

import java.util.List;

public record ScanRequest(
        @NotBlank(message = "target is required")
        @Size(max = 255, message = "target must not exceed 255 characters")
        String target,

        @NotEmpty(message = "at least one port is required")
        @Size(max = 128, message = "no more than 128 ports are allowed")
        List<@Min(value = 1, message = "ports must be between 1 and 65535")
             @Max(value = 65535, message = "ports must be between 1 and 65535") Integer> ports,

        @AssertTrue(message = "authorizationConfirmed must be true; only scan systems you own or are authorized to test")
        boolean authorizationConfirmed
) {
}
