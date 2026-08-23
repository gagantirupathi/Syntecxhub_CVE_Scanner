package com.gagan.cvescanner.service;

import com.gagan.cvescanner.model.CpeStatus;
import org.springframework.stereotype.Service;

import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

@Service
public class CpeService {

    private static final Pattern SAFE_CPE_VERSION = Pattern.compile("^[0-9A-Za-z._+~p-]{1,120}$");
    private static final Map<String, CpeIdentity> CURATED = Map.ofEntries(
            Map.entry("openssh", new CpeIdentity("openbsd", "openssh")),
            Map.entry("apachehttpserver", new CpeIdentity("apache", "http_server")),
            Map.entry("postgresql", new CpeIdentity("postgresql", "postgresql")),
            Map.entry("mysql", new CpeIdentity("oracle", "mysql")),
            Map.entry("nginx", new CpeIdentity("f5", "nginx")),
            Map.entry("redis", new CpeIdentity("redis", "redis")),
            Map.entry("mongodb", new CpeIdentity("mongodb", "mongodb")),
            Map.entry("internetinformationservices", new CpeIdentity("microsoft", "internet_information_services")),
            Map.entry("vsftpd", new CpeIdentity("vsftpd_project", "vsftpd"))
    );

    public CpeResult identify(String vendor, String product, String version) {
        if (product == null || product.isBlank() || version == null || version.isBlank()) {
            return CpeResult.unknown("Product and exact version are required for CPE identification");
        }
        if (!SAFE_CPE_VERSION.matcher(version).matches()) {
            return CpeResult.unknown("Version contains characters that cannot be mapped safely to a CPE");
        }

        CpeIdentity identity = CURATED.get(canonical(product));
        if (identity == null) {
            return CpeResult.unknown("No curated CPE mapping exists for the detected product");
        }
        String cpe = "cpe:2.3:a:" + identity.vendor() + ":" + identity.product() + ":"
                + version.toLowerCase(Locale.ROOT) + ":*:*:*:*:*:*:*";
        return new CpeResult(
                CpeStatus.IDENTIFIED,
                cpe,
                identity.vendor(),
                identity.product(),
                90,
                "Curated scanner mapping; verify against the NVD CPE Dictionary"
        );
    }

    private static String canonical(String value) {
        return value.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
    }

    private record CpeIdentity(String vendor, String product) {
    }

    public record CpeResult(
            CpeStatus status,
            String cpeName,
            String cpeVendor,
            String cpeProduct,
            int confidence,
            String evidence
    ) {
        public static CpeResult unknown(String evidence) {
            return new CpeResult(CpeStatus.UNKNOWN, null, null, null, 0, evidence);
        }
    }
}
