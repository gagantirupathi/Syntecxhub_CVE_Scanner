package com.gagan.cvescanner.service;

import com.gagan.cvescanner.dto.ScanResponse;
import com.gagan.cvescanner.dto.ServiceResponse;
import com.gagan.cvescanner.dto.VulnerabilityResponse;
import com.gagan.cvescanner.model.ConfidenceLevel;
import com.gagan.cvescanner.model.MatchType;
import com.gagan.cvescanner.model.ScanStatus;
import com.gagan.cvescanner.model.Severity;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ReportServiceTest {

    private ReportService service;

    @BeforeEach
    void setUp() {
        ScanService scanService = mock(ScanService.class);
        Instant now = Instant.parse("2026-08-23T10:00:00Z");
        when(scanService.getScan(1L)).thenReturn(new ScanResponse(
                1L, "127.0.0.1", ScanStatus.COMPLETED, now, now, 1, 1, "done"
        ));
        when(scanService.getServices(1L)).thenReturn(List.of(new ServiceResponse(
                10L, "127.0.0.1", 8080, "HTTP", "HTTP", "Apache Software Foundation",
                "Apache HTTP Server", "2.4.49", 95,
                "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*", "IDENTIFIED", "Server: Apache/2.4.49"
        )));
        when(scanService.getVulnerabilities(1L)).thenReturn(List.of(new VulnerabilityResponse(
                1L, 10L, "CVE-2021-41773", "Test", 7.5, Severity.HIGH,
                ConfidenceLevel.CONFIRMED, 100, MatchType.EXACT_CPE_AND_VERSION,
                "Banner and NVD range", "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
                "Apache HTTP Server", "2.4.49", ">= 2.4.49 and <= 2.4.49",
                "Upgrade and verify vendor advisory", 7.5, now
        )));
        service = new ReportService(scanService, JsonMapper.builder().findAndAddModules().build());
    }

    @Test
    void generatesAllSupportedReportFormats() {
        ReportService.ReportDocument json = service.generate(1L, "json");
        ReportService.ReportDocument csv = service.generate(1L, "csv");
        ReportService.ReportDocument html = service.generate(1L, "html");
        ReportService.ReportDocument pdf = service.generate(1L, "pdf");

        assertThat(new String(json.content(), StandardCharsets.UTF_8)).contains("CVE-2021-41773");
        assertThat(new String(csv.content(), StandardCharsets.UTF_8)).contains("VULNERABILITY");
        assertThat(new String(html.content(), StandardCharsets.UTF_8)).contains("Detailed Vulnerabilities");
        assertThat(new String(pdf.content(), 0, 8, StandardCharsets.ISO_8859_1)).startsWith("%PDF-1.4");
    }
}
