package com.gagan.cvescanner.service;

import com.gagan.cvescanner.config.ScannerProperties;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static org.assertj.core.api.Assertions.assertThat;

class PortScannerServiceTest {

    private final ExecutorService executor = Executors.newFixedThreadPool(2);

    @AfterEach
    void shutDown() {
        executor.shutdownNow();
    }

    @Test
    void reportsListeningLocalPortAsOpen() throws Exception {
        ScannerProperties properties = new ScannerProperties();
        properties.setConnectTimeout(Duration.ofMillis(300));
        PortScannerService service = new PortScannerService(properties, executor);

        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            List<PortScannerService.PortScanResult> result = service.scanOpenPorts(
                    InetAddress.getLoopbackAddress(), List.of(server.getLocalPort())
            );
            assertThat(result).hasSize(1);
            assertThat(result.getFirst().open()).isTrue();
        }
    }
}
