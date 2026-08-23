package com.gagan.cvescanner.service;

import com.gagan.cvescanner.config.ScannerProperties;
import org.springframework.stereotype.Service;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Set;

@Service
public class BannerService {

    private static final Set<String> SAFE_HTTP_HEADERS = Set.of(
            "server", "x-powered-by", "via", "x-aspnet-version", "x-generator"
    );

    private final ScannerProperties properties;
    private final HttpClient httpClient;

    public BannerService(ScannerProperties properties) {
        this.properties = properties;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(properties.getConnectTimeout())
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public BannerResult collect(InetAddress address, int port) {
        BannerResult passive = passiveRead(address, port);
        if (!passive.text().isBlank()) {
            return passive;
        }

        BannerResult http = httpHead(address, port, false);
        if (!http.text().isBlank()) {
            return http;
        }

        BannerResult https = httpHead(address, port, true);
        if (!https.text().isBlank()) {
            return https;
        }

        if (port == 6379) {
            BannerResult redis = redisPing(address, port);
            if (!redis.text().isBlank()) return redis;
        }
        if (port == 5432) {
            BannerResult postgres = postgresSslRequest(address, port);
            if (!postgres.text().isBlank()) return postgres;
        }
        if (port == 53) {
            BannerResult dns = dnsTcpQuery(address, port);
            if (!dns.text().isBlank()) return dns;
        }
        if (port == 27017) {
            BannerResult mongo = mongoHello(address, port);
            if (!mongo.text().isBlank()) return mongo;
        }

        return BannerResult.none();
    }

    public BannerResult passiveRead(InetAddress address, int port) {
        try (Socket socket = connect(address, port)) {
            socket.setSoTimeout(Math.toIntExact(properties.getBannerReadTimeout().toMillis()));
            byte[] bytes = readLimited(socket.getInputStream());
            if (bytes.length == 0) return BannerResult.none();
            return new BannerResult(sanitize(bytes), "PASSIVE_BANNER", "TCP", true);
        } catch (IOException exception) {
            return BannerResult.none();
        }
    }

    BannerResult httpHead(InetAddress address, int port, boolean tls) {
        String scheme = tls ? "https" : "http";
        String host = address.getHostAddress();
        if (host.contains(":")) host = "[" + host + "]";
        URI uri;
        try {
            uri = URI.create(scheme + "://" + host + ":" + port + "/");
        } catch (IllegalArgumentException exception) {
            return BannerResult.none();
        }

        HttpRequest request = HttpRequest.newBuilder(uri)
                .timeout(properties.getHttpTimeout())
                .header("User-Agent", "Authorized-CVE-Scanner/1.0")
                .header("Accept", "*/*")
                .method("HEAD", HttpRequest.BodyPublishers.noBody())
                .build();
        try {
            HttpResponse<Void> response = httpClient.send(request, HttpResponse.BodyHandlers.discarding());
            List<String> lines = new ArrayList<>();
            lines.add("HTTP " + response.statusCode());
            response.headers().map().entrySet().stream()
                    .filter(entry -> SAFE_HTTP_HEADERS.contains(entry.getKey().toLowerCase(Locale.ROOT)))
                    .sorted(Comparator.comparing(e -> e.getKey().toLowerCase(Locale.ROOT)))
                    .forEach(entry -> lines.add(entry.getKey() + ": " + String.join(", ", entry.getValue())));
            return new BannerResult(
                    sanitize(String.join("\n", lines).getBytes(StandardCharsets.UTF_8)),
                    tls ? "HTTPS_HEAD" : "HTTP_HEAD",
                    tls ? "HTTPS" : "HTTP",
                    true
            );
        } catch (IOException exception) {
            return BannerResult.none();
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            return BannerResult.none();
        }
    }

    private BannerResult redisPing(InetAddress address, int port) {
        byte[] probe = "*1\r\n$4\r\nPING\r\n".getBytes(StandardCharsets.US_ASCII);
        try (Socket socket = connect(address, port)) {
            socket.setSoTimeout(Math.toIntExact(properties.getBannerReadTimeout().toMillis()));
            socket.getOutputStream().write(probe);
            socket.getOutputStream().flush();
            String response = sanitize(readLimited(socket.getInputStream()));
            if (response.startsWith("+PONG") || response.startsWith("-NOAUTH") || response.startsWith("-DENIED")) {
                return new BannerResult(response, "REDIS_PING", "TCP", true);
            }
        } catch (IOException ignored) {
            // A failed normal protocol probe is not a scanner failure.
        }
        return BannerResult.none();
    }

    private BannerResult postgresSslRequest(InetAddress address, int port) {
        byte[] request = ByteBuffer.allocate(8).putInt(8).putInt(80877103).array();
        try (Socket socket = connect(address, port)) {
            socket.setSoTimeout(Math.toIntExact(properties.getBannerReadTimeout().toMillis()));
            OutputStream output = socket.getOutputStream();
            output.write(request);
            output.flush();
            int response = socket.getInputStream().read();
            if (response == 'S' || response == 'N') {
                return new BannerResult(
                        response == 'S' ? "PostgreSQL SSL supported" : "PostgreSQL SSL not supported",
                        "POSTGRESQL_SSL_REQUEST",
                        "TCP",
                        true
                );
            }
        } catch (IOException ignored) {
            // A failed normal protocol probe is not a scanner failure.
        }
        return BannerResult.none();
    }

    private BannerResult dnsTcpQuery(InetAddress address, int port) {
        byte[] query = new byte[]{
                0, 17, 0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
                0, 0, 2, 0, 1
        };
        try (Socket socket = connect(address, port)) {
            socket.setSoTimeout(Math.toIntExact(properties.getBannerReadTimeout().toMillis()));
            socket.getOutputStream().write(query);
            socket.getOutputStream().flush();
            byte[] response = readLimited(socket.getInputStream());
            if (response.length >= 14 && response[2] == 0x12 && response[3] == 0x34) {
                return new BannerResult("DNS TCP response received", "DNS_QUERY", "TCP", true);
            }
        } catch (IOException ignored) {
            // A failed standard DNS query is not a scanner failure.
        }
        return BannerResult.none();
    }

    private BannerResult mongoHello(InetAddress address, int port) {
        byte[] namespace = "admin.$cmd\0".getBytes(StandardCharsets.US_ASCII);
        byte[] key = "hello\0".getBytes(StandardCharsets.US_ASCII);
        int bsonLength = 4 + 1 + key.length + 4 + 1;
        int messageLength = 16 + 4 + namespace.length + 4 + 4 + bsonLength;
        ByteBuffer request = ByteBuffer.allocate(messageLength).order(ByteOrder.LITTLE_ENDIAN);
        request.putInt(messageLength).putInt(0x43564531).putInt(0).putInt(2004);
        request.putInt(0).put(namespace).putInt(0).putInt(1);
        request.putInt(bsonLength).put((byte) 0x10).put(key).putInt(1).put((byte) 0);

        try (Socket socket = connect(address, port)) {
            socket.setSoTimeout(Math.toIntExact(properties.getBannerReadTimeout().toMillis()));
            socket.getOutputStream().write(request.array());
            socket.getOutputStream().flush();
            byte[] response = readLimited(socket.getInputStream());
            if (response.length >= 16) {
                ByteBuffer header = ByteBuffer.wrap(response, 0, 16).order(ByteOrder.LITTLE_ENDIAN);
                int length = header.getInt();
                header.getInt();
                int responseTo = header.getInt();
                int opcode = header.getInt();
                if (length >= 16 && responseTo == 0x43564531 && (opcode == 1 || opcode == 2013)) {
                    return new BannerResult("MongoDB hello response received", "MONGODB_HELLO", "TCP", true);
                }
            }
        } catch (IOException ignored) {
            // A failed standard MongoDB hello command is not a scanner failure.
        }
        return BannerResult.none();
    }

    private Socket connect(InetAddress address, int port) throws IOException {
        Socket socket = new Socket();
        try {
            socket.connect(new InetSocketAddress(address, port), Math.toIntExact(properties.getConnectTimeout().toMillis()));
            return socket;
        } catch (IOException exception) {
            socket.close();
            throw exception;
        }
    }

    private byte[] readLimited(InputStream input) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[Math.min(512, properties.getMaxBannerBytes())];
        while (output.size() < properties.getMaxBannerBytes()) {
            int remaining = properties.getMaxBannerBytes() - output.size();
            int read = input.read(buffer, 0, Math.min(buffer.length, remaining));
            if (read < 0) break;
            output.write(buffer, 0, read);
            if (input.available() == 0) break;
        }
        return output.toByteArray();
    }

    private String sanitize(byte[] data) {
        String text = new String(data, StandardCharsets.ISO_8859_1);
        StringBuilder safe = new StringBuilder(Math.min(text.length(), properties.getMaxBannerBytes()));
        for (int i = 0; i < text.length() && safe.length() < properties.getMaxBannerBytes(); i++) {
            char ch = text.charAt(i);
            if (ch == '\r' || ch == '\n' || ch == '\t' || (ch >= 32 && ch <= 126)) {
                safe.append(ch);
            } else {
                safe.append('.');
            }
        }
        return safe.toString().replaceAll("[\\r\\n]{3,}", "\n\n").trim();
    }

    public record BannerResult(String text, String source, String protocol, boolean reliable) {
        public static BannerResult none() {
            return new BannerResult("", "NONE", "TCP", false);
        }
    }
}
