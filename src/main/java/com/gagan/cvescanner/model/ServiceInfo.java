package com.gagan.cvescanner.model;

import jakarta.persistence.CascadeType;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.Lob;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.OneToMany;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.util.ArrayList;
import java.util.List;

@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
@Entity
@Table(name = "services", uniqueConstraints = {
        @UniqueConstraint(name = "uk_service_scan_port_protocol", columnNames = {"scan_id", "port", "protocol"})
})
public class ServiceInfo {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "scan_id", nullable = false)
    private Scan scan;

    @Column(nullable = false, length = 255)
    private String host;

    @Column(nullable = false)
    private int port;

    @Column(nullable = false, length = 12)
    private String protocol;

    @Column(name = "service_name", nullable = false, length = 80)
    private String serviceName;

    @Column(length = 160)
    private String vendor;

    @Column(length = 160)
    private String product;

    @Column(length = 120)
    private String version;

    @Lob
    @Column(columnDefinition = "TEXT")
    private String banner;

    @Column(nullable = false)
    private int confidence;

    @Column(name = "cpe_name", length = 500)
    private String cpeName;

    @Column(name = "cpe_status", nullable = false, length = 20)
    private String cpeStatus;

    @Builder.Default
    @OneToMany(mappedBy = "service", cascade = CascadeType.ALL, orphanRemoval = true, fetch = FetchType.LAZY)
    private List<Vulnerability> vulnerabilities = new ArrayList<>();
}
