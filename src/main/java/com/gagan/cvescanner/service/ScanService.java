package com.gagan.cvescanner.service;

import com.gagan.cvescanner.dto.ScanRequest;
import com.gagan.cvescanner.dto.ScanResponse;
import com.gagan.cvescanner.dto.ServiceResponse;
import com.gagan.cvescanner.dto.VulnerabilityResponse;
import com.gagan.cvescanner.exception.ResourceNotFoundException;
import com.gagan.cvescanner.exception.ScanException;
import com.gagan.cvescanner.model.Scan;
import com.gagan.cvescanner.model.ScanStatus;
import com.gagan.cvescanner.model.ServiceInfo;
import com.gagan.cvescanner.model.Vulnerability;
import com.gagan.cvescanner.repository.ScanRepository;
import com.gagan.cvescanner.repository.ServiceInfoRepository;
import com.gagan.cvescanner.repository.VulnerabilityRepository;
import com.gagan.cvescanner.util.TargetValidator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;

@Service
public class ScanService {

    public static final String SAFETY_NOTICE =
            "Only scan systems that you own or have explicit authorization to test.";

    private static final Logger log = LoggerFactory.getLogger(ScanService.class);

    private final ScanRepository scanRepository;
    private final ServiceInfoRepository serviceRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final TargetValidator targetValidator;
    private final PortScannerService portScannerService;
    private final BannerService bannerService;
    private final ServiceDetectionService serviceDetectionService;
    private final VersionDetectionService versionDetectionService;
    private final CpeService cpeService;
    private final NvdService nvdService;
    private final VulnerabilityMatcherService matcherService;

    public ScanService(
            ScanRepository scanRepository,
            ServiceInfoRepository serviceRepository,
            VulnerabilityRepository vulnerabilityRepository,
            TargetValidator targetValidator,
            PortScannerService portScannerService,
            BannerService bannerService,
            ServiceDetectionService serviceDetectionService,
            VersionDetectionService versionDetectionService,
            CpeService cpeService,
            NvdService nvdService,
            VulnerabilityMatcherService matcherService
    ) {
        this.scanRepository = scanRepository;
        this.serviceRepository = serviceRepository;
        this.vulnerabilityRepository = vulnerabilityRepository;
        this.targetValidator = targetValidator;
        this.portScannerService = portScannerService;
        this.bannerService = bannerService;
        this.serviceDetectionService = serviceDetectionService;
        this.versionDetectionService = versionDetectionService;
        this.cpeService = cpeService;
        this.nvdService = nvdService;
        this.matcherService = matcherService;
    }

    public ScanResponse startScan(ScanRequest request) {
        if (!request.authorizationConfirmed()) {
            throw new ScanException(SAFETY_NOTICE + " Explicit authorization confirmation is required.");
        }
        TargetValidator.ValidatedTarget target = targetValidator.validate(request.target());
        Scan scan = scanRepository.save(Scan.builder()
                .target(target.requestedTarget())
                .startedAt(Instant.now())
                .status(ScanStatus.RUNNING)
                .authorizationConfirmed(true)
                .build());

        boolean partial = false;
        String partialReason = null;
        try {
            List<PortScannerService.PortScanResult> openPorts =
                    portScannerService.scanOpenPorts(target.address(), request.ports());

            for (PortScannerService.PortScanResult openPort : openPorts) {
                try {
                    BannerService.BannerResult banner = bannerService.collect(target.address(), openPort.port());
                    ServiceDetectionService.DetectionResult detection =
                            serviceDetectionService.detect(openPort.port(), banner);
                    detection = versionDetectionService.refine(detection, banner.text());
                    CpeService.CpeResult cpe = cpeService.identify(
                            detection.vendor(), detection.product(), detection.version()
                    );

                    ServiceInfo serviceInfo = serviceRepository.save(ServiceInfo.builder()
                            .scan(scan)
                            .host(target.canonicalHost())
                            .port(openPort.port())
                            .protocol(detection.protocol())
                            .serviceName(detection.serviceName())
                            .vendor(detection.vendor())
                            .product(detection.product())
                            .version(detection.version())
                            .banner(banner.text().isBlank() ? openPort.evidence() : banner.text())
                            .confidence(detection.confidence())
                            .cpeName(cpe.cpeName())
                            .cpeStatus(cpe.status().name())
                            .build());

                    NvdService.NvdLookupResult lookup = nvdService.lookup(
                            cpe, detection.vendor(), detection.product()
                    );
                    if ("CVE_LOOKUP_UNAVAILABLE".equals(lookup.status())) {
                        partial = true;
                        partialReason = "One or more NVD lookups were unavailable; no CVEs were fabricated.";
                    }

                    List<VulnerabilityMatcherService.VulnerabilityMatch> matches = matcherService.match(
                            detection, banner, cpe, lookup, target.exposureFactor()
                    );
                    for (VulnerabilityMatcherService.VulnerabilityMatch match : matches) {
                        vulnerabilityRepository.save(toEntity(scan, serviceInfo, match));
                    }
                } catch (RuntimeException serviceFailure) {
                    partial = true;
                    partialReason = "One or more services could not be fully analyzed.";
                    log.warn("Service analysis failed for scan {} port {}: {}",
                            scan.getId(), openPort.port(), serviceFailure.getMessage());
                }
            }

            scan.setCompletedAt(Instant.now());
            scan.setStatus(partial ? ScanStatus.PARTIAL : ScanStatus.COMPLETED);
            scan.setErrorMessage(partialReason);
            scanRepository.save(scan);
            return toResponse(scan);
        } catch (RuntimeException exception) {
            scan.setCompletedAt(Instant.now());
            scan.setStatus(ScanStatus.FAILED);
            scan.setErrorMessage(safeMessage(exception));
            scanRepository.save(scan);
            throw new ScanException("Scan failed safely: " + safeMessage(exception), exception);
        }
    }

    public List<ScanResponse> getAllScans() {
        return scanRepository.findAllByOrderByStartedAtDesc().stream().map(this::toResponse).toList();
    }

    public ScanResponse getScan(Long id) {
        return toResponse(requireScan(id));
    }

    public List<ServiceResponse> getServices(Long scanId) {
        requireScan(scanId);
        return serviceRepository.findByScanIdOrderByPortAsc(scanId).stream().map(this::toServiceResponse).toList();
    }

    public List<VulnerabilityResponse> getVulnerabilities(Long scanId) {
        requireScan(scanId);
        return vulnerabilityRepository.findByScanIdOrderByCvssScoreDesc(scanId).stream()
                .map(this::toVulnerabilityResponse)
                .toList();
    }

    public List<VulnerabilityResponse> getVulnerabilityByCve(String cveId) {
        return vulnerabilityRepository.findByCveIdIgnoreCaseOrderByDiscoveredAtDesc(cveId).stream()
                .map(this::toVulnerabilityResponse)
                .toList();
    }

    private Scan requireScan(Long id) {
        return scanRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Scan " + id + " was not found"));
    }

    private ScanResponse toResponse(Scan scan) {
        int services = serviceRepository.findByScanIdOrderByPortAsc(scan.getId()).size();
        int vulnerabilities = vulnerabilityRepository.findByScanIdOrderByCvssScoreDesc(scan.getId()).size();
        String message = scan.getErrorMessage() == null ? SAFETY_NOTICE : scan.getErrorMessage();
        return new ScanResponse(scan.getId(), scan.getTarget(), scan.getStatus(), scan.getStartedAt(),
                scan.getCompletedAt(), services, vulnerabilities, message);
    }

    private ServiceResponse toServiceResponse(ServiceInfo service) {
        return new ServiceResponse(
                service.getId(), service.getHost(), service.getPort(), service.getProtocol(),
                service.getServiceName(), service.getVendor(), service.getProduct(), service.getVersion(),
                service.getConfidence(), service.getCpeName(), service.getCpeStatus(), service.getBanner()
        );
    }

    public VulnerabilityResponse toVulnerabilityResponse(Vulnerability value) {
        return new VulnerabilityResponse(
                value.getScan().getId(), value.getService().getId(), value.getCveId(), value.getDescription(),
                value.getCvssScore(), value.getSeverity(), value.getConfidence(), value.getConfidenceScore(),
                value.getMatchType(), value.getEvidence(), value.getSource(), value.getDetectedProduct(),
                value.getDetectedVersion(), value.getAffectedVersionRange(), value.getRecommendation(),
                value.getProjectRiskPriority(), value.getDiscoveredAt()
        );
    }

    private static Vulnerability toEntity(
            Scan scan,
            ServiceInfo service,
            VulnerabilityMatcherService.VulnerabilityMatch match
    ) {
        return Vulnerability.builder()
                .scan(scan)
                .service(service)
                .cveId(match.cveId())
                .description(match.description())
                .cvssScore(match.cvssScore())
                .severity(match.severity())
                .confidence(match.confidence())
                .confidenceScore(match.confidenceScore())
                .matchType(match.matchType())
                .evidence(match.evidence())
                .source(match.source())
                .detectedProduct(match.detectedProduct())
                .detectedVersion(match.detectedVersion())
                .affectedVersionRange(match.affectedVersionRange())
                .recommendation(match.recommendation())
                .projectRiskPriority(match.projectRiskPriority())
                .discoveredAt(Instant.now())
                .build();
    }

    private static String safeMessage(Throwable throwable) {
        String message = throwable.getMessage();
        if (message == null || message.isBlank()) return "Unexpected scanner error";
        return message.length() > 500 ? message.substring(0, 500) : message;
    }
}
