package com.gagan.cvescanner.service;

import com.gagan.cvescanner.model.ConfidenceLevel;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ConfidenceServiceTest {

    private final ConfidenceService service = new ConfidenceService();

    @Test
    void exactEvidenceCanBeConfirmed() {
        ConfidenceService.ConfidenceAssessment result = service.calculate(
                new ConfidenceService.ConfidenceInput(true, true, true, true, true)
        );
        assertThat(result.score()).isEqualTo(100);
        assertThat(result.level()).isEqualTo(ConfidenceLevel.CONFIRMED);
    }

    @Test
    void productNameAloneIsNeverConfirmed() {
        ConfidenceService.ConfidenceAssessment result = service.calculate(
                new ConfidenceService.ConfidenceInput(false, false, false, false, false)
        );
        assertThat(result.level()).isEqualTo(ConfidenceLevel.UNKNOWN);
    }
}
