package com.gagan.cvescanner.service;

import com.gagan.cvescanner.dto.ScanResponse;
import com.gagan.cvescanner.dto.ServiceResponse;
import com.gagan.cvescanner.dto.VulnerabilityResponse;
import com.gagan.cvescanner.exception.ScanException;
import com.gagan.cvescanner.model.ConfidenceLevel;
import com.gagan.cvescanner.model.Severity;
import org.springframework.stereotype.Service;
import tools.jackson.databind.json.JsonMapper;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

@Service
public class ReportService {

    private static final String BACKPORT_WARNING =
            "The detected version may appear affected according to upstream version information. "
            + "Vendors may backport security fixes without changing the displayed version. "
            + "Manual verification against the vendor advisory is recommended.";

    private final ScanService scanService;
    private final JsonMapper jsonMapper;

    public ReportService(ScanService scanService, JsonMapper jsonMapper) {
        this.scanService = scanService;
        this.jsonMapper = jsonMapper;
    }

    public ReportDocument generate(Long scanId, String requestedFormat) {
        ReportFormat format = ReportFormat.parse(requestedFormat);
        ReportData data = build(scanId);
        return switch (format) {
            case JSON -> new ReportDocument("application/json", fileName(scanId, "json"), toJson(data));
            case CSV -> new ReportDocument("text/csv; charset=UTF-8", fileName(scanId, "csv"), toCsv(data));
            case HTML -> new ReportDocument("text/html; charset=UTF-8", fileName(scanId, "html"), toHtml(data));
            case PDF -> new ReportDocument("application/pdf", fileName(scanId, "pdf"), toPdf(data));
        };
    }

    ReportData build(Long scanId) {
        ScanResponse scan = scanService.getScan(scanId);
        List<ServiceResponse> services = scanService.getServices(scanId);
        List<VulnerabilityResponse> vulnerabilities = scanService.getVulnerabilities(scanId);

        Map<Severity, Long> severity = new EnumMap<>(Severity.class);
        for (Severity value : Severity.values()) severity.put(value, 0L);
        Map<ConfidenceLevel, Long> confidence = new EnumMap<>(ConfidenceLevel.class);
        for (ConfidenceLevel value : ConfidenceLevel.values()) confidence.put(value, 0L);
        for (VulnerabilityResponse vulnerability : vulnerabilities) {
            severity.compute(vulnerability.severity(), (key, count) -> count + 1L);
            confidence.compute(vulnerability.confidence(), (key, count) -> count + 1L);
        }

        List<String> sources = vulnerabilities.stream().map(VulnerabilityResponse::source).distinct().sorted().toList();
        Map<String, Object> executiveSummary = new LinkedHashMap<>();
        executiveSummary.put("openServices", services.size());
        executiveSummary.put("potentialVulnerabilities", vulnerabilities.size());
        executiveSummary.put("critical", severity.get(Severity.CRITICAL));
        executiveSummary.put("high", severity.get(Severity.HIGH));
        executiveSummary.put("confirmed", confidence.get(ConfidenceLevel.CONFIRMED));
        executiveSummary.put("interpretation", "A scanner finding is not proof of exploitation. Validate against vendor advisories.");

        return new ReportData(
                "Authorized Defensive Vulnerability Scan Report",
                Instant.now(),
                executiveSummary,
                scan,
                "TCP connect scanning with strict timeouts; limited passive banners; HEAD / only for HTTP; "
                        + "safe standard protocol probes; curated CPE mapping; live NVD API data; no exploitation.",
                services,
                vulnerabilities,
                severity,
                confidence,
                List.of(
                        "Prioritize high-CVSS, high-confidence findings on exposed services.",
                        "Validate installed package revisions and vendor advisories before remediation.",
                        "Apply vendor-supported updates, reduce exposure, and retest after changes.",
                        BACKPORT_WARNING
                ),
                List.of(
                        "No scanner can guarantee 100% accuracy.",
                        "Hidden or incomplete banners, ambiguous CPEs, vendor backports, modified software, network filtering, "
                                + "and changing CVE data can cause false positives or false negatives.",
                        "Product-only and unknown-range matches are not confirmed.",
                        "NVD unavailability produces CVE_LOOKUP_UNAVAILABLE and never fabricated CVEs.",
                        "PROJECT RISK PRIORITY is project-specific and is not an official CVSS score."
                ),
                "Identify → Validate → Document → Report → Remediate → Retest → Disclose responsibly. "
                        + "Do not publicly disclose sensitive details before the owner has a reasonable remediation opportunity.",
                sources
        );
    }

    private byte[] toJson(ReportData data) {
        try {
            return jsonMapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(data);
        } catch (Exception exception) {
            throw new ScanException("Could not generate JSON report", exception);
        }
    }

    private byte[] toCsv(ReportData data) {
        StringBuilder csv = new StringBuilder("rowType,scanId,target,host,port,service,product,version,cveId,cvss,severity,confidence,matchType,affectedRange,source,recommendation\r\n");
        for (ServiceResponse service : data.discoveredServices()) {
            csv.append("SERVICE,").append(data.scan().scanId()).append(',')
                    .append(escapeCsv(data.scan().target())).append(',')
                    .append(escapeCsv(service.host())).append(',').append(service.port()).append(',')
                    .append(escapeCsv(service.service())).append(',').append(escapeCsv(service.product())).append(',')
                    .append(escapeCsv(service.version())).append(",,,,,,,,\r\n");
        }
        for (VulnerabilityResponse value : data.detailedVulnerabilities()) {
            ServiceResponse service = data.discoveredServices().stream()
                    .filter(item -> item.serviceId().equals(value.serviceId())).findFirst().orElse(null);
            csv.append("VULNERABILITY,").append(value.scanId()).append(',')
                    .append(escapeCsv(data.scan().target())).append(',')
                    .append(escapeCsv(service == null ? null : service.host())).append(',')
                    .append(service == null ? "" : service.port()).append(',')
                    .append(escapeCsv(service == null ? null : service.service())).append(',')
                    .append(escapeCsv(value.detectedProduct())).append(',').append(escapeCsv(value.detectedVersion())).append(',')
                    .append(escapeCsv(value.cveId())).append(',').append(value.cvss() == null ? "" : value.cvss()).append(',')
                    .append(value.severity()).append(',').append(value.confidence()).append(',').append(value.matchType()).append(',')
                    .append(escapeCsv(value.affectedVersionRange())).append(',').append(escapeCsv(value.source())).append(',')
                    .append(escapeCsv(value.recommendation())).append("\r\n");
        }
        return csv.toString().getBytes(StandardCharsets.UTF_8);
    }

    private byte[] toHtml(ReportData data) {
        StringBuilder html = new StringBuilder();
        html.append("<!doctype html><html><head><meta charset=\"utf-8\"><title>CVE Scanner Report</title>")
                .append("<style>body{font:14px Arial,sans-serif;color:#182230;max-width:1100px;margin:30px auto;padding:0 20px}h1,h2{color:#123b5d}table{border-collapse:collapse;width:100%;margin:12px 0 28px}th,td{border:1px solid #ccd6df;padding:8px;text-align:left;vertical-align:top}th{background:#eef4f8}.warn{padding:12px;background:#fff4cf;border-left:5px solid #d99a00}.critical{color:#9b111e;font-weight:bold}.small{font-size:12px;color:#52606d}code{word-break:break-all}</style></head><body>");
        html.append("<h1>").append(escapeHtml(data.title())).append("</h1>")
                .append("<p class=\"warn\"><strong>Authorized testing only.</strong> ")
                .append(escapeHtml(ScanService.SAFETY_NOTICE)).append("</p>")
                .append("<h2>Executive Summary</h2><ul>");
        data.executiveSummary().forEach((key, value) -> html.append("<li><strong>").append(escapeHtml(key))
                .append(":</strong> ").append(escapeHtml(String.valueOf(value))).append("</li>"));
        html.append("</ul><h2>Target and Scan Date</h2><p>Target: <code>")
                .append(escapeHtml(data.scan().target())).append("</code><br>Started: ")
                .append(data.scan().startedAt()).append("<br>Completed: ").append(data.scan().completedAt()).append("</p>")
                .append("<h2>Methodology</h2><p>").append(escapeHtml(data.methodology())).append("</p>")
                .append("<h2>Discovered Services and Software Versions</h2><table><tr><th>Host</th><th>Port</th><th>Protocol</th><th>Service</th><th>Product</th><th>Version</th><th>Confidence</th><th>CPE</th></tr>");
        for (ServiceResponse s : data.discoveredServices()) {
            html.append("<tr><td>").append(escapeHtml(s.host())).append("</td><td>").append(s.port())
                    .append("</td><td>").append(escapeHtml(s.protocol())).append("</td><td>").append(escapeHtml(s.service()))
                    .append("</td><td>").append(escapeHtml(s.product())).append("</td><td>").append(escapeHtml(s.version()))
                    .append("</td><td>").append(s.confidence()).append("</td><td><code>").append(escapeHtml(s.cpe())).append("</code></td></tr>");
        }
        html.append("</table><h2>Severity Distribution</h2><p>").append(escapeHtml(data.severityDistribution().toString()))
                .append("</p><h2>Confidence Distribution</h2><p>").append(escapeHtml(data.confidenceDistribution().toString()))
                .append("</p><h2>Detailed Vulnerabilities</h2>");
        for (VulnerabilityResponse v : data.detailedVulnerabilities()) {
            html.append("<article><h3>").append(escapeHtml(v.cveId())).append(" — ").append(v.severity()).append("</h3>")
                    .append("<p>").append(escapeHtml(v.description())).append("</p><ul><li>CVSS: ")
                    .append(v.cvss() == null ? "UNKNOWN" : v.cvss()).append("</li><li>Confidence: ")
                    .append(v.confidence()).append(" (").append(v.confidenceScore()).append(")</li><li>Match: ")
                    .append(v.matchType()).append("</li><li>Affected range: ").append(escapeHtml(v.affectedVersionRange()))
                    .append("</li><li>PROJECT RISK PRIORITY: ").append(v.projectRiskPriority() == null ? "UNKNOWN" : v.projectRiskPriority())
                    .append("</li></ul><p><strong>Evidence:</strong> ").append(escapeHtml(v.evidence()))
                    .append("</p><p><strong>Recommendation:</strong> ").append(escapeHtml(v.recommendation()))
                    .append("</p><p class=\"small\">Source: ").append(escapeHtml(v.source())).append("</p></article>");
        }
        appendList(html, "Recommendations", data.recommendations());
        appendList(html, "Limitations", data.limitations());
        html.append("<h2>Responsible Disclosure</h2><p>").append(escapeHtml(data.responsibleDisclosure())).append("</p>");
        appendList(html, "Sources", data.sources());
        html.append("</body></html>");
        return html.toString().getBytes(StandardCharsets.UTF_8);
    }

    private byte[] toPdf(ReportData data) {
        List<String> lines = new ArrayList<>();
        lines.add(data.title());
        lines.add("Generated: " + data.generatedAt());
        lines.add("Target: " + data.scan().target());
        lines.add("Status: " + data.scan().status());
        lines.add("Authorized testing only. " + ScanService.SAFETY_NOTICE);
        lines.add("");
        lines.add("EXECUTIVE SUMMARY");
        data.executiveSummary().forEach((k, v) -> lines.add(k + ": " + v));
        lines.add("");
        lines.add("METHODOLOGY");
        lines.addAll(wrap(data.methodology(), 100));
        lines.add("");
        lines.add("DISCOVERED SERVICES");
        for (ServiceResponse s : data.discoveredServices()) {
            lines.add(s.host() + ":" + s.port() + " " + s.service() + " " + safe(s.product()) + " " + safe(s.version()));
        }
        lines.add("");
        lines.add("DETAILED VULNERABILITIES");
        for (VulnerabilityResponse v : data.detailedVulnerabilities()) {
            lines.add(v.cveId() + " | CVSS " + safe(v.cvss()) + " | " + v.severity() + " | " + v.confidence());
            lines.addAll(wrap("Affected: " + safe(v.affectedVersionRange()), 100));
            lines.addAll(wrap("Evidence: " + v.evidence(), 100));
            lines.addAll(wrap("Recommendation: " + v.recommendation(), 100));
            lines.add("Source: " + v.source());
            lines.add("");
        }
        lines.add("LIMITATIONS");
        data.limitations().forEach(item -> lines.addAll(wrap("- " + item, 100)));
        lines.add("RESPONSIBLE DISCLOSURE");
        lines.addAll(wrap(data.responsibleDisclosure(), 100));
        return SimplePdf.create(lines);
    }

    private static void appendList(StringBuilder html, String title, List<String> values) {
        html.append("<h2>").append(escapeHtml(title)).append("</h2><ul>");
        values.forEach(value -> html.append("<li>").append(escapeHtml(value)).append("</li>"));
        html.append("</ul>");
    }

    private static List<String> wrap(String value, int max) {
        if (value == null) return List.of("UNKNOWN");
        List<String> lines = new ArrayList<>();
        String remaining = value.replaceAll("\\s+", " ").trim();
        while (remaining.length() > max) {
            int split = remaining.lastIndexOf(' ', max);
            if (split < 1) split = max;
            lines.add(remaining.substring(0, split));
            remaining = remaining.substring(split).trim();
        }
        if (!remaining.isEmpty()) lines.add(remaining);
        return lines;
    }

    private static String escapeCsv(Object value) {
        if (value == null) return "";
        return "\"" + String.valueOf(value).replace("\"", "\"\"") + "\"";
    }

    private static String escapeHtml(Object value) {
        if (value == null) return "UNKNOWN";
        return String.valueOf(value).replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
    }

    private static String safe(Object value) {
        return value == null ? "UNKNOWN" : String.valueOf(value);
    }

    private static String fileName(Long scanId, String extension) {
        return "cve-scan-" + scanId + "." + extension;
    }

    public record ReportDocument(String contentType, String fileName, byte[] content) {
    }

    public enum ReportFormat {
        JSON, CSV, HTML, PDF;

        static ReportFormat parse(String value) {
            try {
                return value == null || value.isBlank() ? JSON : valueOf(value.toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException exception) {
                throw new ScanException("Unsupported report format. Use json, csv, html, or pdf");
            }
        }
    }

    public record ReportData(
            String title,
            Instant generatedAt,
            Map<String, Object> executiveSummary,
            ScanResponse scan,
            String methodology,
            List<ServiceResponse> discoveredServices,
            List<VulnerabilityResponse> detailedVulnerabilities,
            Map<Severity, Long> severityDistribution,
            Map<ConfidenceLevel, Long> confidenceDistribution,
            List<String> recommendations,
            List<String> limitations,
            String responsibleDisclosure,
            List<String> sources
    ) {
    }

    private static final class SimplePdf {
        private SimplePdf() {
        }

        static byte[] create(List<String> allLines) {
            List<List<String>> pages = new ArrayList<>();
            for (int i = 0; i < allLines.size(); i += 55) {
                pages.add(allLines.subList(i, Math.min(i + 55, allLines.size())));
            }
            if (pages.isEmpty()) pages.add(List.of("No report content"));

            int pageCount = pages.size();
            int fontObject = 3 + pageCount * 2;
            int totalObjects = fontObject;
            List<String> objects = new ArrayList<>();
            objects.add("<< /Type /Catalog /Pages 2 0 R >>");
            StringBuilder kids = new StringBuilder();
            for (int i = 0; i < pageCount; i++) kids.append(3 + i * 2).append(" 0 R ");
            objects.add("<< /Type /Pages /Kids [" + kids + "] /Count " + pageCount + " >>");
            for (int i = 0; i < pageCount; i++) {
                int contentObject = 4 + i * 2;
                objects.add("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Resources << /Font << /F1 "
                        + fontObject + " 0 R >> >> /Contents " + contentObject + " 0 R >>");
                StringBuilder stream = new StringBuilder("BT /F1 9 Tf 45 800 Td 13 TL ");
                for (String line : pages.get(i)) {
                    stream.append('(').append(pdfEscape(ascii(line))).append(") Tj T* ");
                }
                stream.append("ET");
                byte[] streamBytes = stream.toString().getBytes(StandardCharsets.ISO_8859_1);
                objects.add("<< /Length " + streamBytes.length + " >>\nstream\n" + stream + "\nendstream");
            }
            objects.add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");

            try {
                ByteArrayOutputStream output = new ByteArrayOutputStream();
                write(output, "%PDF-1.4\n%âãÏÓ\n");
                List<Integer> offsets = new ArrayList<>();
                offsets.add(0);
                for (int i = 0; i < objects.size(); i++) {
                    offsets.add(output.size());
                    write(output, (i + 1) + " 0 obj\n" + objects.get(i) + "\nendobj\n");
                }
                int xref = output.size();
                write(output, "xref\n0 " + (totalObjects + 1) + "\n");
                write(output, "0000000000 65535 f \n");
                for (int i = 1; i <= totalObjects; i++) {
                    write(output, String.format(Locale.ROOT, "%010d 00000 n \n", offsets.get(i)));
                }
                write(output, "trailer\n<< /Size " + (totalObjects + 1) + " /Root 1 0 R >>\nstartxref\n"
                        + xref + "\n%%EOF\n");
                return output.toByteArray();
            } catch (IOException impossible) {
                throw new ScanException("Could not create PDF report", impossible);
            }
        }

        private static void write(ByteArrayOutputStream output, String value) throws IOException {
            output.write(value.getBytes(StandardCharsets.ISO_8859_1));
        }

        private static String ascii(String value) {
            return value == null ? "UNKNOWN" : value.replaceAll("[^\\x20-\\x7E]", "?");
        }

        private static String pdfEscape(String value) {
            return value.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)");
        }
    }
}
