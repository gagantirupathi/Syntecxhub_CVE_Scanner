package com.gagan.cvescanner.service;

import com.gagan.cvescanner.util.VersionParser;
import org.springframework.stereotype.Service;

@Service
public class VersionDetectionService {

    private final VersionParser versionParser;

    public VersionDetectionService(VersionParser versionParser) {
        this.versionParser = versionParser;
    }

    public ServiceDetectionService.DetectionResult refine(
            ServiceDetectionService.DetectionResult detection,
            String evidence
    ) {
        if (detection.version() != null && !detection.version().isBlank()) {
            return detection;
        }
        return versionParser.detectSoftware(evidence)
                .map(software -> new ServiceDetectionService.DetectionResult(
                        detection.serviceName(),
                        detection.protocol(),
                        detection.vendor() == null ? software.vendor() : detection.vendor(),
                        detection.product() == null ? software.product() : detection.product(),
                        software.version(),
                        Math.max(detection.confidence(), 80),
                        detection.evidenceType()
                ))
                .orElse(detection);
    }
}
