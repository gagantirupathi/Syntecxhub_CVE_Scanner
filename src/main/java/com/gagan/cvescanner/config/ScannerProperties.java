package com.gagan.cvescanner.config;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

@Getter
@Setter
@Validated
@ConfigurationProperties(prefix = "scanner")
public class ScannerProperties {

    @NotNull
    private Duration connectTimeout = Duration.ofMillis(600);

    @NotNull
    private Duration bannerReadTimeout = Duration.ofMillis(800);

    @NotNull
    private Duration httpTimeout = Duration.ofSeconds(2);

    @Min(1)
    @Max(1024)
    private int maxPorts = 128;

    @Min(1)
    @Max(128)
    private int maxConcurrency = 24;

    @Min(128)
    @Max(16384)
    private int maxBannerBytes = 2048;

    @Min(1)
    @Max(600)
    private int scanRequestsPerMinute = 10;

    private boolean allowLinkLocal = false;
}
