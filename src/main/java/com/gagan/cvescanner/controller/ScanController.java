package com.gagan.cvescanner.controller;

import com.gagan.cvescanner.dto.ScanRequest;
import com.gagan.cvescanner.dto.ScanResponse;
import com.gagan.cvescanner.dto.ServiceResponse;
import com.gagan.cvescanner.dto.VulnerabilityResponse;
import com.gagan.cvescanner.service.ScanService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/scans")
public class ScanController {

    private final ScanService scanService;

    public ScanController(ScanService scanService) {
        this.scanService = scanService;
    }

    @PostMapping
    public ResponseEntity<ScanResponse> start(@Valid @RequestBody ScanRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).body(scanService.startScan(request));
    }

    @GetMapping
    public List<ScanResponse> all() {
        return scanService.getAllScans();
    }

    @GetMapping("/{id}")
    public ScanResponse one(@PathVariable Long id) {
        return scanService.getScan(id);
    }

    @GetMapping("/{id}/services")
    public List<ServiceResponse> services(@PathVariable Long id) {
        return scanService.getServices(id);
    }

    @GetMapping("/{id}/vulnerabilities")
    public List<VulnerabilityResponse> vulnerabilities(@PathVariable Long id) {
        return scanService.getVulnerabilities(id);
    }
}
