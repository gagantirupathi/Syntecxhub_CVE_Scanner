package com.gagan.cvescanner.accuracy;

import com.gagan.cvescanner.util.VersionParser;
import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class AccuracyEvaluationTest {

    private final VersionParser versions = new VersionParser();

    @Test
    void measuresControlledDatasetWithoutClaimingUniversalAccuracy() throws Exception {
        var resource = getClass().getResourceAsStream("/accuracy-dataset.csv");
        assertThat(resource).isNotNull();
        List<String> rows;
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(resource, StandardCharsets.UTF_8))) {
            rows = reader.lines().skip(1).toList();
        }

        int tp = 0, tn = 0, fp = 0, fn = 0;
        for (String row : rows) {
            String[] value = row.split(",", -1);
            String detectedProduct = value[1];
            String detectedVersion = value[2];
            String cveProduct = value[3];
            String start = value[4];
            String end = value[5];
            boolean actual = Boolean.parseBoolean(value[6]);
            boolean predicted = detectedProduct.equalsIgnoreCase(cveProduct)
                    && !detectedVersion.isBlank()
                    && versions.compare(detectedVersion, start) >= 0
                    && versions.compare(detectedVersion, end) < 0;
            if (predicted && actual) tp++;
            else if (!predicted && !actual) tn++;
            else if (predicted) fp++;
            else fn++;
        }

        double precision = ratio(tp, tp + fp);
        double recall = ratio(tp, tp + fn);
        double f1 = 2 * precision * recall / (precision + recall);
        double falsePositiveRate = ratio(fp, fp + tn);
        double falseNegativeRate = ratio(fn, fn + tp);

        assertThat(rows).hasSize(8);
        assertThat(tp).isEqualTo(3);
        assertThat(tn).isEqualTo(3);
        assertThat(fp).isEqualTo(1);
        assertThat(fn).isEqualTo(1);
        assertThat(precision).isEqualTo(0.75);
        assertThat(recall).isEqualTo(0.75);
        assertThat(f1).isEqualTo(0.75);
        assertThat(falsePositiveRate).isEqualTo(0.25);
        assertThat(falseNegativeRate).isEqualTo(0.25);
    }

    private static double ratio(int numerator, int denominator) {
        return denominator == 0 ? 0.0 : (double) numerator / denominator;
    }
}
