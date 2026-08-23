package com.gagan.cvescanner.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

@Configuration
public class SecurityConfig {

    @Bean(name = "scanExecutor", destroyMethod = "shutdown")
    public ExecutorService scanExecutor(ScannerProperties properties) {
        return Executors.newFixedThreadPool(properties.getMaxConcurrency(), runnable -> {
            Thread thread = new Thread(runnable);
            thread.setName("safe-port-scan-" + thread.threadId());
            thread.setDaemon(true);
            return thread;
        });
    }
}
