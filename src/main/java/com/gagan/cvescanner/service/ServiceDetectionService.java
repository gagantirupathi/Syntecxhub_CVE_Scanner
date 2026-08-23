package com.gagan.cvescanner.service;

import org.springframework.stereotype.Service;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class ServiceDetectionService {

    private static final Pattern APACHE = Pattern.compile("(?i)(?:server:\\s*)?(?:Apache|httpd)/([0-9A-Za-z.+~_-]+)");
    private static final Pattern NGINX = Pattern.compile("(?i)(?:server:\\s*)?nginx/([0-9A-Za-z.+~_-]+)");
    private static final Pattern IIS = Pattern.compile("(?i)(?:server:\\s*)?Microsoft-IIS/([0-9A-Za-z.+~_-]+)");
    private static final Pattern OPENSSH = Pattern.compile("(?i)OpenSSH[_/ -]([0-9A-Za-z.+~_-]+)");
    private static final Pattern VSFTPD = Pattern.compile("(?i)vsFTPd[ /]([0-9A-Za-z.+~_-]+)");
    private static final Pattern PROFTPD = Pattern.compile("(?i)ProFTPD[ /]([0-9A-Za-z.+~_-]+)");
    private static final Pattern POSTFIX = Pattern.compile("(?i)(Postfix)");
    private static final Pattern EXIM = Pattern.compile("(?i)Exim[ /]([0-9A-Za-z.+~_-]+)");
    private static final Pattern MYSQL = Pattern.compile("(?i)([0-9]+(?:\\.[0-9]+){1,3}[0-9A-Za-z.+~_-]*).*(?:mysql|mariadb)");

    public DetectionResult detect(int port, BannerService.BannerResult banner) {
        String text = banner.text() == null ? "" : banner.text();
        String lower = text.toLowerCase(Locale.ROOT);

        if (banner.source().equals("HTTP_HEAD") || banner.source().equals("HTTPS_HEAD")) {
            String service = banner.source().equals("HTTPS_HEAD") ? "HTTPS" : "HTTP";
            DetectionResult product = productFromHttp(service, banner.protocol(), text);
            if (product != null) return product;
            return new DetectionResult(service, banner.protocol(), null, null, null, 70, banner.source());
        }

        Matcher matcher = OPENSSH.matcher(text);
        if (matcher.find() && lower.contains("ssh-")) {
            return new DetectionResult("SSH", "TCP", "OpenBSD", "OpenSSH", matcher.group(1), 95, banner.source());
        }

        matcher = VSFTPD.matcher(text);
        if (matcher.find()) {
            return new DetectionResult("FTP", "TCP", "vsftpd project", "vsftpd", matcher.group(1), 90, banner.source());
        }
        matcher = PROFTPD.matcher(text);
        if (matcher.find()) {
            return new DetectionResult("FTP", "TCP", "ProFTPD Project", "ProFTPD", matcher.group(1), 90, banner.source());
        }
        if (lower.startsWith("220") && lower.contains("ftp")) {
            return new DetectionResult("FTP", "TCP", null, null, null, 65, banner.source());
        }

        matcher = EXIM.matcher(text);
        if (matcher.find() && (lower.contains("smtp") || lower.startsWith("220"))) {
            return new DetectionResult("SMTP", "TCP", "Exim", "Exim", matcher.group(1), 90, banner.source());
        }
        matcher = POSTFIX.matcher(text);
        if (matcher.find() && (lower.contains("smtp") || lower.startsWith("220"))) {
            return new DetectionResult("SMTP", "TCP", "Postfix", "Postfix", null, 80, banner.source());
        }
        if (lower.startsWith("220") && (lower.contains("smtp") || lower.contains("esmtp"))) {
            return new DetectionResult("SMTP", "TCP", null, null, null, 65, banner.source());
        }

        matcher = MYSQL.matcher(text);
        if (matcher.find()) {
            String product = lower.contains("mariadb") ? "MariaDB" : "MySQL";
            String vendor = lower.contains("mariadb") ? "MariaDB Foundation" : "Oracle";
            return new DetectionResult("MYSQL", "TCP", vendor, product, matcher.group(1), 85, banner.source());
        }

        if (banner.source().equals("REDIS_PING")) {
            return new DetectionResult("REDIS", "TCP", "Redis", "Redis", null, 90, banner.source());
        }
        if (banner.source().equals("POSTGRESQL_SSL_REQUEST")) {
            return new DetectionResult("POSTGRESQL", "TCP", "PostgreSQL Global Development Group", "PostgreSQL", null, 90, banner.source());
        }
        if (banner.source().equals("DNS_QUERY")) {
            return new DetectionResult("DNS", "TCP", null, null, null, 85, banner.source());
        }
        if (banner.source().equals("MONGODB_HELLO")) {
            return new DetectionResult("MONGODB", "TCP", "MongoDB", "MongoDB", null, 90, banner.source());
        }

        return new DetectionResult("UNKNOWN", "TCP", null, null, null, 10,
                text.isBlank() ? "Open TCP port; no identifying response" : banner.source());
    }

    private DetectionResult productFromHttp(String service, String protocol, String text) {
        Matcher matcher = APACHE.matcher(text);
        if (matcher.find()) {
            return new DetectionResult(service, protocol, "Apache Software Foundation", "Apache HTTP Server", matcher.group(1), 95, "HTTP Server header");
        }
        matcher = NGINX.matcher(text);
        if (matcher.find()) {
            return new DetectionResult(service, protocol, "F5", "nginx", matcher.group(1), 95, "HTTP Server header");
        }
        matcher = IIS.matcher(text);
        if (matcher.find()) {
            return new DetectionResult(service, protocol, "Microsoft", "Internet Information Services", matcher.group(1), 95, "HTTP Server header");
        }
        return null;
    }

    public record DetectionResult(
            String serviceName,
            String protocol,
            String vendor,
            String product,
            String version,
            int confidence,
            String evidenceType
    ) {
    }
}
