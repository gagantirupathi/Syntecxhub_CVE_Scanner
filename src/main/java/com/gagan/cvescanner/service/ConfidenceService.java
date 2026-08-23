package com.gagan.cvescanner.service;

import com.gagan.cvescanner.model.ConfidenceLevel;
import org.springframework.stereotype.Service;

@Service
public class ConfidenceService {

    public ConfidenceAssessment calculate(ConfidenceInput input) {
        int score = 0;
        if (input.exactCpeMatch()) score += 40;
        if (input.exactVersionEvidence()) score += 30;
        if (input.reliableBanner()) score += 15;
        if (input.vendorConfirmed()) score += 10;
        if (input.nvdAffectedRangeConfirmed()) score += 5;
        score = Math.min(100, score);

        ConfidenceLevel level;
        if (score >= 90 && input.exactCpeMatch() && input.exactVersionEvidence()
                && input.nvdAffectedRangeConfirmed()) {
            level = ConfidenceLevel.CONFIRMED;
        } else if (score >= 75) {
            level = ConfidenceLevel.HIGH_CONFIDENCE;
        } else if (score >= 50) {
            level = ConfidenceLevel.MEDIUM_CONFIDENCE;
        } else if (score >= 25) {
            level = ConfidenceLevel.LOW_CONFIDENCE;
        } else {
            level = ConfidenceLevel.UNKNOWN;
        }
        return new ConfidenceAssessment(score, level);
    }

    public record ConfidenceInput(
            boolean exactCpeMatch,
            boolean exactVersionEvidence,
            boolean reliableBanner,
            boolean vendorConfirmed,
            boolean nvdAffectedRangeConfirmed
    ) {
    }

    public record ConfidenceAssessment(int score, ConfidenceLevel level) {
    }
}
