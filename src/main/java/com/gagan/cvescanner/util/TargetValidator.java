package com.gagan.cvescanner.util;

import com.gagan.cvescanner.config.ScannerProperties;
import com.gagan.cvescanner.exception.InvalidTargetException;
import org.springframework.stereotype.Component;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Locale;
import java.util.regex.Pattern;

@Component
public class TargetValidator {

    private static final Pattern IPV4_TEXT = Pattern.compile("^(?:\\d{1,3}\\.){3}\\d{1,3}$");
    private static final Pattern IPV6_TEXT = Pattern.compile("^[0-9A-Fa-f:.]+$");
    private final ScannerProperties properties;

    public TargetValidator(ScannerProperties properties) {
        this.properties = properties;
    }

    public ValidatedTarget validate(String input) {
        if (input == null || input.isBlank()) {
            throw new InvalidTargetException("Target is required");
        }

        String target = input.trim();
        if (target.length() > 255 || containsForbiddenCharacters(target)) {
            throw new InvalidTargetException("Malformed target");
        }

        String lower = target.toLowerCase(Locale.ROOT);
        if ("localhost".equals(lower)) {
            return resolveLoopback(target);
        }

        String literal = stripIpv6Brackets(target);
        InetAddress address;
        if (IPV4_TEXT.matcher(literal).matches()) {
            validateIpv4Octets(literal);
            address = parseLiteral(literal, Inet4Address.class);
        } else if (literal.contains(":") && IPV6_TEXT.matcher(literal).matches()) {
            address = parseLiteral(literal, Inet6Address.class);
        } else {
            throw new InvalidTargetException(
                    "Only localhost and literal private IPv4/IPv6 addresses are allowed; hostnames are disabled to prevent SSRF"
            );
        }

        if (address.isAnyLocalAddress() || address.isMulticastAddress()) {
            throw new InvalidTargetException("Unspecified and multicast targets are not allowed");
        }
        if (!isAllowedAddress(address)) {
            throw new InvalidTargetException("Target is not in an allowed localhost or private network range");
        }

        return new ValidatedTarget(target, address.getHostAddress(), address, address.isLoopbackAddress() ? 0.75d : 1.0d);
    }

    private ValidatedTarget resolveLoopback(String requested) {
        try {
            InetAddress address = InetAddress.getByName("127.0.0.1");
            return new ValidatedTarget(requested, address.getHostAddress(), address, 0.75d);
        } catch (UnknownHostException impossible) {
            throw new InvalidTargetException("Localhost could not be resolved");
        }
    }

    private boolean isAllowedAddress(InetAddress address) {
        if (address.isLoopbackAddress()) {
            return true;
        }
        if (address instanceof Inet4Address) {
            byte[] b = address.getAddress();
            int first = Byte.toUnsignedInt(b[0]);
            int second = Byte.toUnsignedInt(b[1]);
            boolean rfc1918 = first == 10
                    || (first == 172 && second >= 16 && second <= 31)
                    || (first == 192 && second == 168);
            boolean linkLocal = first == 169 && second == 254;
            return rfc1918 || (properties.isAllowLinkLocal() && linkLocal);
        }
        if (address instanceof Inet6Address) {
            byte[] b = address.getAddress();
            int first = Byte.toUnsignedInt(b[0]);
            int second = Byte.toUnsignedInt(b[1]);
            boolean uniqueLocal = (first & 0xFE) == 0xFC;
            boolean linkLocal = first == 0xFE && (second & 0xC0) == 0x80;
            return uniqueLocal || (properties.isAllowLinkLocal() && linkLocal);
        }
        return false;
    }

    private static boolean containsForbiddenCharacters(String target) {
        return target.chars().anyMatch(ch -> Character.isWhitespace(ch)
                || ch == '/' || ch == '\\' || ch == '@' || ch == '?' || ch == '#');
    }

    private static String stripIpv6Brackets(String target) {
        if (target.startsWith("[") && target.endsWith("]")) {
            return target.substring(1, target.length() - 1);
        }
        if (target.contains("[") || target.contains("]")) {
            throw new InvalidTargetException("Malformed IPv6 target");
        }
        return target;
    }

    private static void validateIpv4Octets(String value) {
        for (String part : value.split("\\.")) {
            if (part.length() > 1 && part.startsWith("0")) {
                throw new InvalidTargetException("IPv4 octets with leading zeros are not allowed");
            }
            int octet;
            try {
                octet = Integer.parseInt(part);
            } catch (NumberFormatException exception) {
                throw new InvalidTargetException("Malformed IPv4 target");
            }
            if (octet > 255) {
                throw new InvalidTargetException("Malformed IPv4 target");
            }
        }
    }

    private static InetAddress parseLiteral(String literal, Class<? extends InetAddress> expectedType) {
        try {
            InetAddress address = InetAddress.getByName(literal);
            if (!expectedType.isInstance(address)) {
                throw new InvalidTargetException("Malformed IP target");
            }
            return address;
        } catch (UnknownHostException exception) {
            throw new InvalidTargetException("Malformed IP target");
        }
    }

    public record ValidatedTarget(
            String requestedTarget,
            String canonicalHost,
            InetAddress address,
            double exposureFactor
    ) {
    }
}
