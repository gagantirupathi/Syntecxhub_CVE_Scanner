-- PostgreSQL reference schema. In the dev profile Hibernate can create/update this schema.
-- Run as the cve_scanner database owner if you prefer explicit DDL management.

CREATE TABLE IF NOT EXISTS scans (
    id BIGSERIAL PRIMARY KEY,
    target VARCHAR(255) NOT NULL,
    started_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ,
    status VARCHAR(20) NOT NULL,
    authorization_confirmed BOOLEAN NOT NULL,
    error_message VARCHAR(1000)
);

CREATE TABLE IF NOT EXISTS services (
    id BIGSERIAL PRIMARY KEY,
    scan_id BIGINT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host VARCHAR(255) NOT NULL,
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    protocol VARCHAR(12) NOT NULL,
    service_name VARCHAR(80) NOT NULL,
    vendor VARCHAR(160),
    product VARCHAR(160),
    version VARCHAR(120),
    banner TEXT,
    confidence INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    cpe_name VARCHAR(500),
    cpe_status VARCHAR(20) NOT NULL,
    CONSTRAINT uk_service_scan_port_protocol UNIQUE (scan_id, port, protocol)
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id BIGSERIAL PRIMARY KEY,
    scan_id BIGINT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    service_id BIGINT NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    cve_id VARCHAR(32) NOT NULL,
    description TEXT NOT NULL,
    cvss_score DOUBLE PRECISION,
    severity VARCHAR(20) NOT NULL,
    confidence VARCHAR(30) NOT NULL,
    confidence_score INTEGER NOT NULL CHECK (confidence_score BETWEEN 0 AND 100),
    match_type VARCHAR(40) NOT NULL,
    evidence TEXT NOT NULL,
    source VARCHAR(1000) NOT NULL,
    detected_product VARCHAR(160),
    detected_version VARCHAR(120),
    affected_version_range VARCHAR(1000),
    recommendation TEXT NOT NULL,
    project_risk_priority DOUBLE PRECISION,
    discovered_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uk_vulnerability_service_cve UNIQUE (service_id, cve_id)
);

CREATE INDEX IF NOT EXISTS idx_services_scan_id ON services(scan_id);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_scan_id ON vulnerabilities(scan_id);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_cve_id ON vulnerabilities(cve_id);
