package com.gagan.cvescanner.util;

import org.springframework.stereotype.Component;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class VersionParser {

    private static final Pattern VERSION = Pattern.compile("(?i)(\\d+(?:\\.\\d+){0,5}(?:[a-z]+\\d*)?(?:[-+~][0-9a-z._-]+)?)");
    private static final Pattern OPENSSH = Pattern.compile("(?i)OpenSSH[_/ -]([0-9][0-9A-Za-z.+~_-]*)");
    private static final Pattern APACHE = Pattern.compile("(?i)(?:Apache|httpd)[/ ]([0-9][0-9A-Za-z.+~_-]*)");
    private static final Pattern NGINX = Pattern.compile("(?i)nginx[/ ]([0-9][0-9A-Za-z.+~_-]*)");
    private static final Pattern POSTGRESQL = Pattern.compile("(?i)PostgreSQL[/ ]([0-9][0-9A-Za-z.+~_-]*)");
    private static final Pattern MYSQL = Pattern.compile("(?i)(?:MySQL[/ ]|^)([0-9]+(?:\\.[0-9]+){1,3}[0-9A-Za-z.+~_-]*)");

    public Optional<SoftwareVersion> detectSoftware(String text) {
        if (text == null || text.isBlank()) {
            return Optional.empty();
        }
        Optional<SoftwareVersion> detected = match(text, OPENSSH, "OpenBSD", "OpenSSH");
        if (detected.isPresent()) return detected;
        detected = match(text, APACHE, "Apache Software Foundation", "Apache HTTP Server");
        if (detected.isPresent()) return detected;
        detected = match(text, NGINX, "F5", "nginx");
        if (detected.isPresent()) return detected;
        detected = match(text, POSTGRESQL, "PostgreSQL Global Development Group", "PostgreSQL");
        if (detected.isPresent()) return detected;
        return match(text, MYSQL, "Oracle", "MySQL");
    }

    public Optional<ParsedVersion> parse(String raw) {
        if (raw == null || raw.isBlank()) {
            return Optional.empty();
        }
        Matcher matcher = VERSION.matcher(raw.trim());
        if (!matcher.find()) {
            return Optional.empty();
        }
        String value = matcher.group(1);
        Matcher numeric = Pattern.compile("^(\\d+)(?:\\.(\\d+))?(?:\\.(\\d+))?(.*)$").matcher(value);
        if (!numeric.matches()) {
            return Optional.empty();
        }
        int major = parseIntSafe(numeric.group(1));
        int minor = parseIntSafe(numeric.group(2));
        int patch = parseIntSafe(numeric.group(3));
        String suffix = numeric.group(4) == null ? "" : numeric.group(4);
        return Optional.of(new ParsedVersion(raw, value, major, minor, patch, suffix));
    }

    public int compare(String left, String right) {
        List<Token> a = tokenize(left);
        List<Token> b = tokenize(right);
        int max = Math.max(a.size(), b.size());
        for (int i = 0; i < max; i++) {
            Token ta = i < a.size() ? a.get(i) : Token.numeric(BigInteger.ZERO);
            Token tb = i < b.size() ? b.get(i) : Token.numeric(BigInteger.ZERO);
            int result = ta.compareTo(tb);
            if (result != 0) {
                return result;
            }
        }
        return 0;
    }

    public boolean hasDistributionOrBuildSuffix(String version) {
        if (version == null) return false;
        String v = version.toLowerCase(Locale.ROOT);
        return v.contains("ubuntu") || v.contains("debian") || v.contains("el")
                || v.contains("rhel") || v.contains("fc") || v.contains("build") || v.contains("+");
    }

    private Optional<SoftwareVersion> match(String text, Pattern pattern, String vendor, String product) {
        Matcher matcher = pattern.matcher(text);
        if (!matcher.find()) {
            return Optional.empty();
        }
        String version = matcher.group(1);
        return parse(version).map(parsed -> new SoftwareVersion(vendor, product, version, parsed));
    }

    private static List<Token> tokenize(String value) {
        if (value == null) return List.of();
        String normalized = value.trim().toLowerCase(Locale.ROOT).replaceFirst("^[^0-9]*", "");
        Matcher matcher = Pattern.compile("\\d+|[a-z]+", Pattern.CASE_INSENSITIVE).matcher(normalized);
        List<Token> tokens = new ArrayList<>();
        while (matcher.find()) {
            String token = matcher.group();
            if (Character.isDigit(token.charAt(0))) {
                tokens.add(Token.numeric(new BigInteger(token)));
            } else {
                tokens.add(Token.text(token));
            }
        }
        return tokens;
    }

    private static int parseIntSafe(String value) {
        if (value == null || value.isBlank()) return 0;
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException exception) {
            return Integer.MAX_VALUE;
        }
    }

    public record ParsedVersion(
            String original,
            String normalized,
            int major,
            int minor,
            int patch,
            String suffix
    ) {
    }

    public record SoftwareVersion(
            String vendor,
            String product,
            String version,
            ParsedVersion parsedVersion
    ) {
    }

    private record Token(BigInteger number, String text, boolean numeric) implements Comparable<Token> {
        static Token numeric(BigInteger value) { return new Token(value, null, true); }
        static Token text(String value) { return new Token(null, value, false); }

        @Override
        public int compareTo(Token other) {
            if (numeric && other.numeric) return number.compareTo(other.number);
            if (!numeric && !other.numeric) return text.compareTo(other.text);
            // A textual patch/build suffix (for example OpenSSH p1) sorts after
            // the otherwise equal base release. This is natural version order,
            // not lexicographic String order.
            return numeric ? -1 : 1;
        }
    }
}
