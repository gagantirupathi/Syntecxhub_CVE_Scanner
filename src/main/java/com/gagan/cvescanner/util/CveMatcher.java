package com.gagan.cvescanner.util;

import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

@Component
public class CveMatcher {

    private final VersionParser versionParser;

    public CveMatcher(VersionParser versionParser) {
        this.versionParser = versionParser;
    }

    public RangeEvaluation evaluate(String detectedProduct, String detectedVersion, List<AffectedRule> rules) {
        if (detectedVersion == null || detectedVersion.isBlank()) {
            return new RangeEvaluation(RangeStatus.UNKNOWN, "Detected version is unavailable");
        }
        if (rules == null || rules.isEmpty()) {
            return new RangeEvaluation(RangeStatus.UNKNOWN, "NVD did not provide an affected version rule");
        }

        List<String> relevantDescriptions = new ArrayList<>();
        boolean evaluatedAtLeastOne = false;
        boolean broadRuleSeen = false;

        for (AffectedRule rule : rules) {
            CpeParts parts = parseCpe(rule.criteria());
            if (parts == null || !sameProduct(detectedProduct, parts.product())) {
                continue;
            }
            relevantDescriptions.add(rule.describe());
            String criteriaVersion = parts.version();
            boolean hasBounds = rule.hasBounds();

            if (criteriaVersion != null && !criteriaVersion.equals("*") && !criteriaVersion.equals("-")) {
                evaluatedAtLeastOne = true;
                if (versionParser.compare(detectedVersion, criteriaVersion) == 0) {
                    return new RangeEvaluation(RangeStatus.MATCH, rule.describe());
                }
                continue;
            }

            if (!hasBounds) {
                broadRuleSeen = true;
                continue;
            }

            evaluatedAtLeastOne = true;
            if (withinBounds(detectedVersion, rule)) {
                return new RangeEvaluation(RangeStatus.MATCH, rule.describe());
            }
        }

        if (evaluatedAtLeastOne) {
            return new RangeEvaluation(
                    RangeStatus.NO_MATCH,
                    relevantDescriptions.isEmpty() ? "No product-specific affected range" : String.join(" OR ", relevantDescriptions)
            );
        }
        if (broadRuleSeen) {
            return new RangeEvaluation(
                    RangeStatus.UNKNOWN,
                    "NVD contains a broad product rule without a version boundary; environmental conditions may apply"
            );
        }
        return new RangeEvaluation(RangeStatus.UNKNOWN, "No matching NVD product rule was found");
    }

    public boolean sameVendor(String detectedVendor, String cpeVendor) {
        if (detectedVendor == null || cpeVendor == null) return false;
        return canonical(detectedVendor).contains(canonical(cpeVendor))
                || canonical(cpeVendor).contains(canonical(detectedVendor));
    }

    public boolean sameProduct(String detectedProduct, String cpeProduct) {
        if (detectedProduct == null || cpeProduct == null) return false;
        String a = canonicalProduct(detectedProduct);
        String b = canonicalProduct(cpeProduct);
        return a.equals(b) || a.contains(b) || b.contains(a);
    }

    public CpeParts parseCpe(String cpe) {
        if (cpe == null || !cpe.startsWith("cpe:2.3:")) return null;
        List<String> components = splitEscaped(cpe);
        if (components.size() < 6) return null;
        return new CpeParts(components.get(2), unescape(components.get(3)), unescape(components.get(4)), unescape(components.get(5)));
    }

    private boolean withinBounds(String detected, AffectedRule rule) {
        if (notBlank(rule.versionStartIncluding())
                && versionParser.compare(detected, rule.versionStartIncluding()) < 0) return false;
        if (notBlank(rule.versionStartExcluding())
                && versionParser.compare(detected, rule.versionStartExcluding()) <= 0) return false;
        if (notBlank(rule.versionEndIncluding())
                && versionParser.compare(detected, rule.versionEndIncluding()) > 0) return false;
        if (notBlank(rule.versionEndExcluding())
                && versionParser.compare(detected, rule.versionEndExcluding()) >= 0) return false;
        return true;
    }

    private static List<String> splitEscaped(String value) {
        List<String> parts = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        boolean escaped = false;
        for (char ch : value.toCharArray()) {
            if (escaped) {
                current.append(ch);
                escaped = false;
            } else if (ch == '\\') {
                current.append(ch);
                escaped = true;
            } else if (ch == ':') {
                parts.add(current.toString());
                current.setLength(0);
            } else {
                current.append(ch);
            }
        }
        parts.add(current.toString());
        return parts;
    }

    private static String unescape(String value) {
        return value == null ? null : value.replace("\\:", ":").replace("\\!", "!").replace("\\\\", "\\");
    }

    private static String canonicalProduct(String value) {
        String canonical = canonical(value);
        return switch (canonical) {
            case "apache", "apachehttpd", "httpd", "httpserver" -> "apachehttpserver";
            case "opensshserver" -> "openssh";
            case "postgres" -> "postgresql";
            case "mysqlserver" -> "mysql";
            default -> canonical;
        };
    }

    private static String canonical(String value) {
        return value.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
    }

    private static boolean notBlank(String value) {
        return value != null && !value.isBlank();
    }

    public enum RangeStatus { MATCH, NO_MATCH, UNKNOWN }

    public record RangeEvaluation(RangeStatus status, String affectedRange) {
    }

    public record CpeParts(String part, String vendor, String product, String version) {
    }

    public record AffectedRule(
            String criteria,
            boolean vulnerable,
            String versionStartIncluding,
            String versionStartExcluding,
            String versionEndIncluding,
            String versionEndExcluding,
            String matchCriteriaId
    ) {
        public boolean hasBounds() {
            return notBlank(versionStartIncluding) || notBlank(versionStartExcluding)
                    || notBlank(versionEndIncluding) || notBlank(versionEndExcluding);
        }

        public String describe() {
            CpeParts parts = basicParts(criteria);
            String exact = parts == null ? null : parts.version();
            if (exact != null && !exact.equals("*") && !exact.equals("-")) {
                return "= " + exact;
            }
            List<String> values = new ArrayList<>();
            if (notBlank(versionStartIncluding)) values.add(">= " + versionStartIncluding);
            if (notBlank(versionStartExcluding)) values.add("> " + versionStartExcluding);
            if (notBlank(versionEndIncluding)) values.add("<= " + versionEndIncluding);
            if (notBlank(versionEndExcluding)) values.add("< " + versionEndExcluding);
            return values.isEmpty() ? "All/unspecified versions (environmental conditions may apply)" : String.join(" and ", values);
        }

        private static CpeParts basicParts(String cpe) {
            if (cpe == null) return null;
            String[] p = cpe.split(":", -1);
            return p.length >= 6 ? new CpeParts(p[2], p[3], p[4], p[5]) : null;
        }
    }
}
