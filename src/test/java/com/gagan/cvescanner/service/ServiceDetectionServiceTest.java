package com.gagan.cvescanner.service;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ServiceDetectionServiceTest {

    private final ServiceDetectionService service = new ServiceDetectionService();

    @Test
    void identifiesSshFromBannerNotPortAlone() {
        ServiceDetectionService.DetectionResult result = service.detect(8088,
                new BannerService.BannerResult("SSH-2.0-OpenSSH_9.2p1 Ubuntu-2ubuntu2", "PASSIVE_BANNER", "TCP", true));
        assertThat(result.serviceName()).isEqualTo("SSH");
        assertThat(result.product()).isEqualTo("OpenSSH");
        assertThat(result.version()).isEqualTo("9.2p1");
    }

    @Test
    void identifiesApacheFromHttpHeader() {
        ServiceDetectionService.DetectionResult result = service.detect(12345,
                new BannerService.BannerResult("HTTP 200\nServer: Apache/2.4.57", "HTTP_HEAD", "HTTP", true));
        assertThat(result.serviceName()).isEqualTo("HTTP");
        assertThat(result.product()).isEqualTo("Apache HTTP Server");
    }

    @Test
    void doesNotClaimServiceFromPortOnly() {
        ServiceDetectionService.DetectionResult result = service.detect(22, BannerService.BannerResult.none());
        assertThat(result.serviceName()).isEqualTo("UNKNOWN");
        assertThat(result.confidence()).isLessThan(25);
    }
}
