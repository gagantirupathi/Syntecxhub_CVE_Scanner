package com.gagan.cvescanner.repository;

import com.gagan.cvescanner.model.ConfidenceLevel;
import com.gagan.cvescanner.model.MatchType;
import com.gagan.cvescanner.model.Scan;
import com.gagan.cvescanner.model.ScanStatus;
import com.gagan.cvescanner.model.ServiceInfo;
import com.gagan.cvescanner.model.Severity;
import com.gagan.cvescanner.model.Vulnerability;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest
@Transactional
class RepositoryIntegrationTest {

    private final ScanRepository scanRepository;
    private final ServiceInfoRepository serviceRepository;
    private final VulnerabilityRepository vulnerabilityRepository;

    @Autowired
    RepositoryIntegrationTest(
            ScanRepository scanRepository,
            ServiceInfoRepository serviceRepository,
            VulnerabilityRepository vulnerabilityRepository
    ) {
        this.scanRepository = scanRepository;
        this.serviceRepository = serviceRepository;
        this.vulnerabilityRepository = vulnerabilityRepository;
    }

    @Test
    void persistsRelationshipsAndQueriesByScanAndCve() {
        Scan scan = scanRepository.save(Scan.builder()
                .target("127.0.0.1").startedAt(Instant.now()).status(ScanStatus.COMPLETED)
                .authorizationConfirmed(true).build());
        ServiceInfo service = serviceRepository.save(ServiceInfo.builder()
                .scan(scan).host("127.0.0.1").port(8080).protocol("HTTP").serviceName("HTTP")
                .product("Apache HTTP Server").version("2.4.49").confidence(95).cpeStatus("IDENTIFIED").build());
        vulnerabilityRepository.save(Vulnerability.builder()
                .scan(scan).service(service).cveId("CVE-2021-41773").description("Test")
                .cvssScore(7.5).severity(Severity.HIGH).confidence(ConfidenceLevel.CONFIRMED)
                .confidenceScore(100).matchType(MatchType.EXACT_CPE_AND_VERSION).evidence("evidence")
                .source("https://nvd.nist.gov/vuln/detail/CVE-2021-41773")
                .affectedVersionRange("=2.4.49").recommendation("upgrade").discoveredAt(Instant.now()).build());

        assertThat(serviceRepository.findByScanIdOrderByPortAsc(scan.getId())).hasSize(1);
        assertThat(vulnerabilityRepository.findByScanIdOrderByCvssScoreDesc(scan.getId())).hasSize(1);
        assertThat(vulnerabilityRepository.findByCveIdIgnoreCaseOrderByDiscoveredAtDesc("cve-2021-41773")).hasSize(1);
    }
}
