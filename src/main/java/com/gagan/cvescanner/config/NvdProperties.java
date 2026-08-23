package com.gagan.cvescanner.config;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

@Getter
@Setter
@Validated
@ConfigurationProperties(prefix = "scanner.nvd")
public class NvdProperties {

    @NotBlank
    private String baseUrl = "https://services.nvd.nist.gov/rest/json/cves/2.0";

    private String apiKey = "";

    @NotNull
    private Duration connectTimeout = Duration.ofSeconds(5);

    @NotNull
    private Duration requestTimeout = Duration.ofSeconds(20);

    @NotNull
    private Duration cacheTtl = Duration.ofHours(6);

    @Min(0)
    @Max(5)
    private int maxRetries = 3;

    @Min(1)
    @Max(2000)
    private int resultsPerPage = 500;

    @Min(1)
    @Max(10000)
    private int maxResults = 2000;
}
