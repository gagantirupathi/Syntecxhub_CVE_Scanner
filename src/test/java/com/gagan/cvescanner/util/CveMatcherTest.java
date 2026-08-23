package com.gagan.cvescanner.util;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class CveMatcherTest {

    private final CveMatcher matcher = new CveMatcher(new VersionParser());
    private final List<CveMatcher.AffectedRule> apacheRange = List.of(new CveMatcher.AffectedRule(
            "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
            true, "2.4.0", null, null, "2.4.51", "test-rule"
    ));

    @Test
    void matchesAffectedVersionRange() {
        assertThat(matcher.evaluate("Apache HTTP Server", "2.4.49", apacheRange).status())
                .isEqualTo(CveMatcher.RangeStatus.MATCH);
    }

    @Test
    void rejectsPatchedVersion() {
        assertThat(matcher.evaluate("Apache HTTP Server", "2.4.57", apacheRange).status())
                .isEqualTo(CveMatcher.RangeStatus.NO_MATCH);
    }

    @Test
    void returnsUnknownWithoutVersion() {
        assertThat(matcher.evaluate("Apache HTTP Server", null, apacheRange).status())
                .isEqualTo(CveMatcher.RangeStatus.UNKNOWN);
    }
}
