package com.gagan.cvescanner.service;

import com.gagan.cvescanner.config.NvdProperties;
import com.gagan.cvescanner.model.CpeStatus;
import com.gagan.cvescanner.model.Severity;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class NvdServiceTest {

    @Test
    void parsesRealisticNvdResponseWithoutInventingValues() throws Exception {
        HttpClient client = mock(HttpClient.class);
        @SuppressWarnings("unchecked")
        HttpResponse<String> response = mock(HttpResponse.class);
        when(response.statusCode()).thenReturn(200);
        when(response.body()).thenReturn("""
                {
                  "totalResults": 1,
                  "vulnerabilities": [{
                    "cve": {
                      "id": "CVE-2021-41773",
                      "descriptions": [{"lang":"en","value":"Path traversal in Apache HTTP Server."}],
                      "metrics": {"cvssMetricV31":[{"cvssData":{"baseScore":7.5,"baseSeverity":"HIGH"}}]},
                      "configurations": [{"nodes":[{"cpeMatch":[{
                        "vulnerable":true,
                        "criteria":"cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                        "versionStartIncluding":"2.4.49",
                        "versionEndIncluding":"2.4.49",
                        "matchCriteriaId":"test"
                      }]}]}]
                    }
                  }]
                }
                """);
        doReturn(response).when(client).send(any(), any());

        NvdProperties properties = new NvdProperties();
        properties.setMaxRetries(0);
        properties.setRequestTimeout(Duration.ofSeconds(1));
        NvdService service = new NvdService(client, JsonMapper.builder().build(), properties);
        CpeService.CpeResult cpe = new CpeService.CpeResult(CpeStatus.IDENTIFIED,
                "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*", "apache", "http_server", 90, "test");

        NvdService.NvdLookupResult result = service.lookup(cpe, "Apache", "Apache HTTP Server");
        assertThat(result.status()).isEqualTo("AVAILABLE");
        assertThat(result.cves()).hasSize(1);
        assertThat(result.cves().getFirst().cveId()).isEqualTo("CVE-2021-41773");
        assertThat(result.cves().getFirst().cvssScore()).isEqualTo(7.5);
        assertThat(result.cves().getFirst().severity()).isEqualTo(Severity.HIGH);
        assertThat(result.cves().getFirst().affectedRules()).hasSize(1);
    }

    @Test
    void returnsUnavailableRatherThanFakeCvesOnFailure() throws Exception {
        HttpClient client = mock(HttpClient.class);
        @SuppressWarnings("unchecked")
        HttpResponse<String> response = mock(HttpResponse.class);
        when(response.statusCode()).thenReturn(503);
        doReturn(response).when(client).send(any(), any());
        NvdProperties properties = new NvdProperties();
        properties.setMaxRetries(0);
        NvdService service = new NvdService(client, JsonMapper.builder().build(), properties);

        NvdService.NvdLookupResult result = service.lookup(
                CpeService.CpeResult.unknown("none"), "Apache", "Apache HTTP Server");
        assertThat(result.status()).isEqualTo("CVE_LOOKUP_UNAVAILABLE");
        assertThat(result.cves()).isEmpty();
    }
}
