package com.gagan.cvescanner.controller;

import com.gagan.cvescanner.dto.HealthResponse;
import com.gagan.cvescanner.service.ScanService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;

@RestController
@RequestMapping("/api")
public class HealthController {

    @GetMapping("/health")
    public ResponseEntity<HealthResponse> health() {
        return ResponseEntity.ok(new HealthResponse(
                "UP", "cve-scanner", ScanService.SAFETY_NOTICE, Instant.now()
        ));
    }
}
