package com.gagan.cvescanner.service;

import com.gagan.cvescanner.config.ScannerProperties;
import com.gagan.cvescanner.exception.ScanException;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;

@Service
public class PortScannerService {

    private final ScannerProperties properties;
    private final ExecutorService scanExecutor;

    public PortScannerService(
            ScannerProperties properties,
            @Qualifier("scanExecutor") ExecutorService scanExecutor
    ) {
        this.properties = properties;
        this.scanExecutor = scanExecutor;
    }

    public List<PortScanResult> scanOpenPorts(InetAddress address, List<Integer> requestedPorts) {
        if (address == null) {
            throw new ScanException("Validated target address is required");
        }
        List<Integer> ports = requestedPorts.stream()
                .filter(Objects::nonNull)
                .distinct()
                .sorted()
                .toList();
        if (ports.isEmpty() || ports.size() > properties.getMaxPorts()) {
            throw new ScanException("Port list must contain between 1 and " + properties.getMaxPorts() + " unique ports");
        }

        List<CompletableFuture<PortScanResult>> futures = ports.stream()
                .map(port -> CompletableFuture.supplyAsync(() -> probe(address, port), scanExecutor))
                .toList();

        return futures.stream()
                .map(CompletableFuture::join)
                .filter(PortScanResult::open)
                .toList();
    }

    PortScanResult probe(InetAddress address, int port) {
        long started = System.nanoTime();
        try (Socket socket = new Socket()) {
            socket.connect(
                    new InetSocketAddress(address, port),
                    Math.toIntExact(properties.getConnectTimeout().toMillis())
            );
            long latency = (System.nanoTime() - started) / 1_000_000L;
            return new PortScanResult(port, true, latency, "TCP connection established");
        } catch (IOException exception) {
            long latency = (System.nanoTime() - started) / 1_000_000L;
            return new PortScanResult(port, false, latency, "CLOSED_OR_FILTERED");
        }
    }

    public record PortScanResult(int port, boolean open, long latencyMillis, String evidence) {
    }
}
