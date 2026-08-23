# Authorized Vulnerability / CVE Scanner

A lightweight defensive scanner built with Java 21, Spring Boot 4.1.1, Spring Web, Spring Data JPA, PostgreSQL, Jakarta Validation, Lombok, Maven, and the NVD CVE API.

> **Only scan systems that you own or have explicit authorization to test.**

The application performs service discovery, limited safe banner/header collection, product/version detection, curated CPE mapping, live NVD lookup, affected-version matching, evidence-based confidence scoring, and report generation. It never attempts exploitation.

## Accuracy statement

This project targets **maximum practical accuracy**, not literal 100% accuracy. Hidden banners, vendor backports, CPE ambiguity, modified software, filtering, and changing CVE data can create false positives and false negatives. If evidence is insufficient, findings say:

> Insufficient evidence to confirm this vulnerability.

See [`docs/accuracy-report.md`](docs/accuracy-report.md) for the measured synthetic dataset result: precision 75%, recall 75%, F1 75%, false-positive rate 25%, and false-negative rate 25%. Those measurements apply only to that controlled eight-case dataset.

## Implemented workflow

```text
Authorization confirmation
        ↓
Target allowlist validation
        ↓
Bounded TCP port discovery
        ↓
Limited banner / safe protocol response
        ↓
Service + product + version detection
        ↓
Curated CPE mapping or UNKNOWN
        ↓
Live NVD API lookup
        ↓
Affected version-range matching
        ↓
Confidence + severity + PROJECT RISK PRIORITY
        ↓
PostgreSQL persistence
        ↓
JSON / CSV / HTML / PDF reports
```

## Safety behavior

- API binds to localhost (`127.0.0.1`) by default.
- Scan targets are limited to localhost, RFC 1918 IPv4, and IPv6 unique-local addresses.
- Arbitrary hostnames and arbitrary URL fetching are rejected.
- Every scan requires `authorizationConfirmed: true`.
- A request can contain at most 128 ports.
- Connect, banner, HTTP, and NVD timeouts are bounded.
- Scan requests are rate-limited.
- HTTP detection uses only `HEAD /` and never crawls or follows redirects.
- Banners are size-limited and sanitized.
- NVD failures return `CVE_LOOKUP_UNAVAILABLE`; fake CVEs and fake CVSS scores are never created.
- No exploit execution, brute force, credential attacks, persistence, privilege escalation, or denial-of-service features exist.

## Project structure

```text
src/main/java/com/gagan/cvescanner/
├── CveScannerApplication.java
├── config/       # NVD, scanner settings, rate limit, bounded executor
├── controller/   # scan, vulnerability, report, health APIs
├── dto/          # validated request and response DTOs
├── exception/    # clean JSON error handling
├── model/        # JPA entities and enums
├── repository/   # Spring Data repositories
├── service/      # scan workflow, detection, CPE, NVD, matcher, reports
└── util/         # target validation, version parser, range matcher
```

Full phase mapping is in [`docs/implementation-phases.md`](docs/implementation-phases.md).

## Requirements

- JDK 21
- Maven 3.9+
- PostgreSQL 15+ or Docker Desktop
- IntelliJ IDEA
- Optional NVD API key

Verify the toolchain:

```cmd
java -version
javac -version
mvn -version
```

Maven must report Java 21.

## IntelliJ IDEA setup

1. Open IntelliJ IDEA.
2. Select **File → Open** and choose `D:\cve-scanner`.
3. Trust the project and wait for Maven import.
4. Open **File → Project Structure → Project** and select JDK 21.
5. Open **Settings → Build, Execution, Deployment → Compiler → Annotation Processors** and enable annotation processing.
6. Enable the Lombok plugin under **Settings → Plugins** if needed.
7. Configure PostgreSQL and environment variables as described below.
8. Run `CveScannerApplication`.
9. Use `http/cve-scanner.http`, IntelliJ HTTP Client, curl, or Postman to test the API.

## PostgreSQL option A: Docker Desktop

Copy `.env.example` to `.env` and replace the sample password with a long random value. `.env` is ignored by Git.

Windows CMD:

```cmd
cd /d D:\cve-scanner
copy .env.example .env
notepad .env
docker compose up -d
docker compose ps
```

Set matching application variables in the same CMD window:

```cmd
set "DB_URL=jdbc:postgresql://localhost:5432/cve_scanner"
set "DB_USERNAME=cve_scanner"
set "DB_PASSWORD=the-password-you-put-in-dot-env"
```

Stop PostgreSQL later with:

```cmd
docker compose down
```

Use `docker compose down -v` only when you intentionally want to delete the database volume.

## PostgreSQL option B: installed PostgreSQL

Run with an administrative PostgreSQL account:

```sql
CREATE USER cve_scanner WITH PASSWORD 'replace-with-a-long-random-password';
CREATE DATABASE cve_scanner OWNER cve_scanner;
GRANT ALL PRIVILEGES ON DATABASE cve_scanner TO cve_scanner;
```

Then set environment variables; never put the password in Git:

```cmd
set "DB_URL=jdbc:postgresql://localhost:5432/cve_scanner"
set "DB_USERNAME=cve_scanner"
set "DB_PASSWORD=replace-with-your-real-local-password"
```

The `dev` profile uses `spring.jpa.hibernate.ddl-auto=update`. A reference PostgreSQL schema is also available in `database/schema.sql`. For controlled production operation, apply reviewed DDL and set `JPA_DDL_AUTO=validate`.

## NVD API key

The application works without a key but NVD applies stricter public rate limits. Store the key in an environment variable:

```cmd
set "NVD_API_KEY=your-real-nvd-api-key"
```

Never commit the key. The scanner sends it only in the NVD `apiKey` request header.

## Build and test

```cmd
cd /d D:\cve-scanner
mvn clean test
mvn clean package
```

Expected test summary:

```text
Tests run: 28, Failures: 0, Errors: 0, Skipped: 0
BUILD SUCCESS
```

The executable JAR is:

```text
target\cve-scanner-1.0.0-SNAPSHOT.jar
```

## Run

With database environment variables set:

```cmd
mvn spring-boot:run
```

Or:

```cmd
java -jar target\cve-scanner-1.0.0-SNAPSHOT.jar
```

Expected startup includes:

```text
Tomcat started on port 8080
Started CveScannerApplication
```

Test health:

```cmd
curl -i http://localhost:8080/api/health
```

## Start an authorized scan

```cmd
curl -X POST http://localhost:8080/api/scans ^
  -H "Content-Type: application/json" ^
  -d "{\"target\":\"127.0.0.1\",\"ports\":[22,80,443,5432,6379,8080,27017],\"authorizationConfirmed\":true}"
```

Request body:

```json
{
  "target": "127.0.0.1",
  "ports": [22, 80, 443, 5432, 6379, 8080, 27017],
  "authorizationConfirmed": true
}
```

Public IPs, arbitrary hostnames, malformed addresses, and requests without authorization confirmation are rejected.

## REST API

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/api/scans` | Run an authorized bounded scan |
| `GET` | `/api/scans` | List scans |
| `GET` | `/api/scans/{id}` | Scan status and summary |
| `GET` | `/api/scans/{id}/services` | Discovered services |
| `GET` | `/api/scans/{id}/vulnerabilities` | Stored findings |
| `GET` | `/api/vulnerabilities/{cveId}` | Stored findings by CVE ID |
| `GET` | `/api/scans/{id}/report?format=json` | JSON report |
| `GET` | `/api/scans/{id}/report?format=csv` | CSV report |
| `GET` | `/api/scans/{id}/report?format=html` | Self-contained HTML report |
| `GET` | `/api/scans/{id}/report?format=pdf` | Lightweight PDF report |
| `GET` | `/api/health` | Health and safety notice |

Complete IntelliJ HTTP Client examples are in `http/cve-scanner.http`.

## Confidence model

| Evidence | Score |
|---|---:|
| Exact curated CPE/product match | +40 |
| Exact detected version with NVD affected-range match | +30 |
| Reliable banner/header/protocol response | +15 |
| Vendor confirmed | +10 |
| NVD affected range confirmed | +5 |

Labels:

- 90–100: `CONFIRMED`, only when exact CPE, exact version evidence, and NVD range confirmation gates are all met
- 75–89: `HIGH_CONFIDENCE`
- 50–74: `MEDIUM_CONFIDENCE`
- 25–49: `LOW_CONFIDENCE`
- 0–24: `UNKNOWN`

A product name alone can never be `CONFIRMED`.

## CVSS and project risk priority

CVSS score/severity comes directly from NVD. Missing CVSS remains `null`/`UNKNOWN`.

```text
PROJECT RISK PRIORITY = CVSS × confidence factor × exposure factor
```

This is clearly labeled **PROJECT RISK PRIORITY** and is not an official CVSS calculation.

## Version and backport warning

Versions are tokenized and compared numerically; Java string comparison is not used. Every relevant report warns:

> The detected version may appear affected according to upstream version information. Vendors may backport security fixes without changing the displayed version. Manual verification against the vendor advisory is recommended.

## Reports

Reports contain:

- Executive Summary
- Target and Scan Date
- Methodology
- Discovered Services
- Software Versions
- Vulnerability Summary
- Detailed Vulnerabilities
- Severity Distribution
- Confidence Distribution
- Recommendations
- Limitations
- Responsible Disclosure
- Sources

## Responsible disclosure and triage

Read [`docs/responsible-disclosure-and-triage.md`](docs/responsible-disclosure-and-triage.md).

The expected process is:

```text
Detection → Validation → Confirmation → Risk Assessment
→ Prioritization → Remediation → Retesting
```

A scanner finding is not automatically proof of exploitation.

## Common errors

### `mvn` is not recognized

```cmd
set "MAVEN_HOME=D:\apache-maven-3.9.16"
set "PATH=%MAVEN_HOME%\bin;%PATH%"
mvn -version
```

### Maven uses the wrong Java version

Set `JAVA_HOME` to JDK 21, then open a new terminal:

```cmd
set "JAVA_HOME=C:\Program Files\Java\jdk-21"
set "PATH=%JAVA_HOME%\bin;%PATH%"
mvn -version
```

Use your actual JDK installation path.

### PostgreSQL authentication failure

Confirm `DB_USERNAME`, `DB_PASSWORD`, the database name, and whether the container/service is running:

```cmd
docker compose ps
```

### Port 8080 is in use

```cmd
set "SERVER_PORT=8081"
mvn spring-boot:run
```

### NVD returns unavailable

Configure an API key, check Internet access, and retry after the rate-limit window. The scanner intentionally returns `CVE_LOOKUP_UNAVAILABLE` instead of creating fake findings.

## Update GitHub

After copying these completed files into `D:\cve-scanner` and testing:

```cmd
cd /d D:\cve-scanner
git status
git add .
git commit -m "Complete defensive CVE scanner phases 2 through 17"
git push origin main
```

LF-to-CRLF messages on Windows are informational and do not indicate failure.

## Security review

See [`docs/security-review.md`](docs/security-review.md) before using the application outside a private localhost lab.

## License and authorization

Use only for systems you own or have explicit written permission to test. You are responsible for authorization scope, legal compliance, data protection, operational safety, and responsible disclosure.
