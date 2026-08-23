package com.gagan.cvescanner.controller;

import com.gagan.cvescanner.dto.ScanRequest;
import com.gagan.cvescanner.dto.ScanResponse;
import com.gagan.cvescanner.model.ScanStatus;
import com.gagan.cvescanner.service.ReportService;
import com.gagan.cvescanner.service.ScanService;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ControllersTest {

    @Test
    void scanControllerReturnsCreatedResponse() {
        ScanService service = mock(ScanService.class);
        ScanRequest request = new ScanRequest("127.0.0.1", List.of(8080), true);
        ScanResponse response = new ScanResponse(1L, "127.0.0.1", ScanStatus.COMPLETED,
                Instant.now(), Instant.now(), 1, 0, "done");
        when(service.startScan(request)).thenReturn(response);

        var result = new ScanController(service).start(request);
        assertThat(result.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        assertThat(result.getBody()).isEqualTo(response);
    }

    @Test
    void reportControllerSetsAttachmentHeaders() {
        ReportService service = mock(ReportService.class);
        when(service.generate(1L, "json")).thenReturn(new ReportService.ReportDocument(
                "application/json", "cve-scan-1.json", "{}".getBytes(StandardCharsets.UTF_8)
        ));
        var response = new ReportController(service).report(1L, "json");
        assertThat(response.getStatusCode().is2xxSuccessful()).isTrue();
        assertThat(response.getHeaders().getContentDisposition().getFilename()).isEqualTo("cve-scan-1.json");
    }
}
