package com.gagan.cvescanner.service;

import com.gagan.cvescanner.config.ScannerProperties;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

class BannerServiceTest {

    @Test
    void readsLimitedPassiveBannerSafely() throws Exception {
        ScannerProperties properties = new ScannerProperties();
        properties.setConnectTimeout(Duration.ofMillis(500));
        properties.setBannerReadTimeout(Duration.ofMillis(500));
        properties.setMaxBannerBytes(128);
        BannerService service = new BannerService(properties);

        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            CompletableFuture<Void> writer = CompletableFuture.runAsync(() -> {
                try (var socket = server.accept()) {
                    socket.getOutputStream().write("SSH-2.0-OpenSSH_9.2p1\r\n".getBytes(StandardCharsets.US_ASCII));
                    socket.getOutputStream().flush();
                } catch (Exception exception) {
                    throw new RuntimeException(exception);
                }
            });
            BannerService.BannerResult result = service.passiveRead(
                    InetAddress.getLoopbackAddress(), server.getLocalPort()
            );
            writer.get(2, TimeUnit.SECONDS);
            assertThat(result.text()).contains("OpenSSH_9.2p1");
            assertThat(result.text().length()).isLessThanOrEqualTo(128);
            assertThat(result.reliable()).isTrue();
        }
    }
}
