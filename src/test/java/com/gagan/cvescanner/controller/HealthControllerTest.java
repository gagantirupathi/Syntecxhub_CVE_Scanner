package com.gagan.cvescanner.controller;

import com.gagan.cvescanner.dto.HealthResponse;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;

import static org.assertj.core.api.Assertions.assertThat;

class HealthControllerTest {

    private final HealthController controller = new HealthController();

    @Test
    void healthReturnsUpAndSafetyNotice() {
        ResponseEntity<HealthResponse> responseEntity = controller.health();
        HealthResponse response = responseEntity.getBody();

        assertThat(responseEntity.getStatusCode().is2xxSuccessful()).isTrue();
        assertThat(response).isNotNull();
        assertThat(response.status()).isEqualTo("UP");
        assertThat(response.application()).isEqualTo("cve-scanner");
        assertThat(response.safetyNotice())
                .isEqualTo("Only scan systems that you own or have explicit authorization to test.");
        assertThat(response.timestamp()).isNotNull();
    }
}
