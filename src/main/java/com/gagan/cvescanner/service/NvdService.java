package com.gagan.cvescanner.service;

import com.gagan.cvescanner.config.NvdProperties;
import com.gagan.cvescanner.model.CpeStatus;
import com.gagan.cvescanner.model.Severity;
import com.gagan.cvescanner.util.CveMatcher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

@Service
public class NvdService {

    private static final Logger log = LoggerFactory.getLogger(NvdService.class);
    private static final Pattern CVE_ID = Pattern.compile("^CVE-\\d{4}-\\d{4,}$");
    private static final String UNAVAILABLE = "CVE_LOOKUP_UNAVAILABLE";

    private final HttpClient httpClient;
    private final JsonMapper jsonMapper;
    private final NvdProperties properties;
    private final Map<String, CacheEntry> cache = new ConcurrentHashMap<>();

    public NvdService(
            @Qualifier("nvdHttpClient") HttpClient httpClient,
            JsonMapper jsonMapper,
            NvdProperties properties
    ) {
        this.httpClient = httpClient;
        this.jsonMapper = jsonMapper;
        this.properties = properties;
        validateBaseUrl(properties.getBaseUrl());
    }

    public NvdLookupResult lookup(CpeService.CpeResult cpe, String vendor, String product) {
        if ((product == null || product.isBlank()) && cpe.status() == CpeStatus.UNKNOWN) {
            return new NvdLookupResult("SKIPPED", List.of(),
                    "Product is unknown; NVD lookup was not attempted", Instant.now(), false);
        }

        String query;
        String cacheKey;
        if (cpe.status() == CpeStatus.IDENTIFIED && cpe.cpeName() != null) {
            query = "cpeName=" + encode(cpe.cpeName());
            cacheKey = "cpe:" + cpe.cpeName();
        } else {
            String keywords = ((vendor == null ? "" : vendor + " ") + product).trim();
            query = "keywordSearch=" + encode(keywords);
            cacheKey = "keyword:" + keywords.toLowerCase(Locale.ROOT);
        }

        CacheEntry cached = cache.get(cacheKey);
        Instant now = Instant.now();
        if (cached != null && cached.createdAt().plus(properties.getCacheTtl()).isAfter(now)) {
            return cached.result();
        }

        try {
            NvdLookupResult result = fetchAll(query);
            cache.put(cacheKey, new CacheEntry(now, result));
            return result;
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            return unavailable("NVD lookup was interrupted");
        } catch (Exception exception) {
            log.warn("NVD lookup unavailable: {}", exception.getMessage());
            return unavailable("NVD lookup failed; no vulnerabilities were fabricated");
        }
    }

    private NvdLookupResult fetchAll(String query) throws IOException, InterruptedException {
        List<NvdCve> cves = new ArrayList<>();
        int startIndex = 0;
        int totalResults = Integer.MAX_VALUE;
        boolean truncated = false;

        while (startIndex < totalResults && cves.size() < properties.getMaxResults()) {
            int pageSize = Math.min(properties.getResultsPerPage(), properties.getMaxResults() - cves.size());
            String url = properties.getBaseUrl() + "?" + query
                    + "&startIndex=" + startIndex + "&resultsPerPage=" + pageSize;
            HttpResponse<String> response = sendWithRetry(URI.create(url));
            if (response.statusCode() != 200) {
                return unavailable("NVD returned HTTP " + response.statusCode());
            }

            JsonNode root = jsonMapper.readTree(response.body());
            validateResponse(root);
            totalResults = root.path("totalResults").asInt(0);
            JsonNode vulnerabilities = root.path("vulnerabilities");
            int before = cves.size();
            for (JsonNode vulnerability : vulnerabilities) {
                parseCve(vulnerability.path("cve")).ifPresent(cves::add);
            }
            int received = vulnerabilities.size();
            if (received == 0 || cves.size() == before && startIndex + pageSize >= totalResults) break;
            startIndex += received;

            if (startIndex < totalResults && cves.size() < properties.getMaxResults()) {
                long delay = properties.getApiKey() == null || properties.getApiKey().isBlank() ? 6500L : 700L;
                Thread.sleep(delay);
            }
        }

        if (startIndex < totalResults) truncated = true;
        return new NvdLookupResult(
                "AVAILABLE",
                List.copyOf(cves),
                truncated ? "NVD results were capped at " + properties.getMaxResults() : "NVD lookup completed",
                Instant.now(),
                truncated
        );
    }

    private HttpResponse<String> sendWithRetry(URI uri) throws IOException, InterruptedException {
        HttpResponse<String> last = null;
        for (int attempt = 0; attempt <= properties.getMaxRetries(); attempt++) {
            HttpRequest.Builder builder = HttpRequest.newBuilder(uri)
                    .timeout(properties.getRequestTimeout())
                    .header("Accept", "application/json")
                    .header("User-Agent", "Authorized-CVE-Scanner/1.0")
                    .GET();
            if (properties.getApiKey() != null && !properties.getApiKey().isBlank()) {
                builder.header("apiKey", properties.getApiKey());
            }
            last = httpClient.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (last.statusCode() == 200) return last;
            if (!isRetryable(last.statusCode()) || attempt == properties.getMaxRetries()) return last;
            Thread.sleep(retryDelay(last, attempt));
        }
        return last;
    }

    private java.util.Optional<NvdCve> parseCve(JsonNode cve) {
        String id = cve.path("id").asText("");
        if (!CVE_ID.matcher(id).matches()) return java.util.Optional.empty();

        String description = "No English description supplied by NVD.";
        for (JsonNode item : cve.path("descriptions")) {
            if ("en".equalsIgnoreCase(item.path("lang").asText())) {
                description = item.path("value").asText(description);
                break;
            }
        }

        Cvss cvss = parseCvss(cve.path("metrics"));
        List<CveMatcher.AffectedRule> rules = new ArrayList<>();
        collectRules(cve.path("configurations"), rules);
        return java.util.Optional.of(new NvdCve(
                id,
                description,
                cvss.score(),
                cvss.severity(),
                List.copyOf(rules),
                "https://nvd.nist.gov/vuln/detail/" + id
        ));
    }

    private void collectRules(JsonNode node, List<CveMatcher.AffectedRule> rules) {
        if (node == null || node.isMissingNode() || node.isNull()) return;
        if (node.isArray()) {
            for (JsonNode child : node) collectRules(child, rules);
            return;
        }
        JsonNode matches = node.path("cpeMatch");
        if (matches.isArray()) {
            for (JsonNode match : matches) {
                if (!match.path("vulnerable").asBoolean(false)) continue;
                rules.add(new CveMatcher.AffectedRule(
                        textOrNull(match, "criteria"),
                        true,
                        textOrNull(match, "versionStartIncluding"),
                        textOrNull(match, "versionStartExcluding"),
                        textOrNull(match, "versionEndIncluding"),
                        textOrNull(match, "versionEndExcluding"),
                        textOrNull(match, "matchCriteriaId")
                ));
            }
        }
        collectRules(node.path("nodes"), rules);
    }

    private Cvss parseCvss(JsonNode metrics) {
        for (String key : List.of("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")) {
            JsonNode entries = metrics.path(key);
            if (!entries.isArray() || entries.isEmpty()) continue;
            JsonNode data = entries.get(0).path("cvssData");
            if (!data.has("baseScore")) continue;
            Double score = data.path("baseScore").asDouble();
            String suppliedSeverity = data.path("baseSeverity").asText("");
            Severity severity;
            try {
                severity = suppliedSeverity.isBlank()
                        ? Severity.fromCvss(score)
                        : Severity.valueOf(suppliedSeverity.toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException exception) {
                severity = Severity.fromCvss(score);
            }
            return new Cvss(score, severity);
        }
        return new Cvss(null, Severity.UNKNOWN);
    }

    private static String textOrNull(JsonNode node, String field) {
        JsonNode value = node.path(field);
        return value.isMissingNode() || value.isNull() || value.asText().isBlank() ? null : value.asText();
    }

    private static boolean isRetryable(int status) {
        return status == 403 || status == 429 || status >= 500;
    }

    private static long retryDelay(HttpResponse<String> response, int attempt) {
        String retryAfter = response.headers().firstValue("Retry-After").orElse("");
        try {
            return Math.min(30_000L, Long.parseLong(retryAfter) * 1000L);
        } catch (NumberFormatException ignored) {
            return Math.min(8000L, 1000L << attempt);
        }
    }

    private static void validateResponse(JsonNode root) throws IOException {
        if (root == null || !root.has("vulnerabilities") || !root.path("vulnerabilities").isArray()) {
            throw new IOException("Invalid NVD response structure");
        }
    }

    private static void validateBaseUrl(String value) {
        URI uri = URI.create(value);
        if (!"https".equalsIgnoreCase(uri.getScheme())
                || !"services.nvd.nist.gov".equalsIgnoreCase(uri.getHost())
                || !"/rest/json/cves/2.0".equals(uri.getPath())) {
            throw new IllegalArgumentException("NVD base URL must be the official NVD CVE 2.0 HTTPS endpoint");
        }
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private NvdLookupResult unavailable(String message) {
        return new NvdLookupResult(UNAVAILABLE, List.of(), message, Instant.now(), false);
    }

    private record CacheEntry(Instant createdAt, NvdLookupResult result) {
    }

    private record Cvss(Double score, Severity severity) {
    }

    public record NvdLookupResult(
            String status,
            List<NvdCve> cves,
            String message,
            Instant fetchedAt,
            boolean truncated
    ) {
    }

    public record NvdCve(
            String cveId,
            String description,
            Double cvssScore,
            Severity severity,
            List<CveMatcher.AffectedRule> affectedRules,
            String source
    ) {
    }
}
