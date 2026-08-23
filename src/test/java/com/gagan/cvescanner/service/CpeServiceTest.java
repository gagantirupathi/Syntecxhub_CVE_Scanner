package com.gagan.cvescanner.service;

import com.gagan.cvescanner.model.CpeStatus;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class CpeServiceTest {

    private final CpeService service = new CpeService();

    @Test
    void mapsOnlyCuratedKnownProductWithVersion() {
        CpeService.CpeResult result = service.identify(
                "Apache Software Foundation", "Apache HTTP Server", "2.4.57"
        );
        assertThat(result.status()).isEqualTo(CpeStatus.IDENTIFIED);
        assertThat(result.cpeName()).isEqualTo("cpe:2.3:a:apache:http_server:2.4.57:*:*:*:*:*:*:*");
    }

    @Test
    void doesNotInventUnknownCpe() {
        assertThat(service.identify("Unknown", "Mystery Server", "1.0").status())
                .isEqualTo(CpeStatus.UNKNOWN);
        assertThat(service.identify("OpenBSD", "OpenSSH", null).status())
                .isEqualTo(CpeStatus.UNKNOWN);
    }
}
