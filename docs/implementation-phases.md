# Implementation Phases

All requested phases are represented in the current codebase:

1. **Spring Boot setup** — Java 21, Maven, Web, Validation, Lombok, tests.
2. **PostgreSQL/JPA** — `Scan`, `ServiceInfo`, and `Vulnerability` relationships and schema.
3. **Repositories** — scan, service, and vulnerability queries.
4. **Target validation** — localhost/private literal IP allowlist and SSRF defenses.
5. **Safe port scanner** — bounded TCP connect checks with strict timeout/concurrency.
6. **Banner grabbing** — limited passive reads and safe protocol probes.
7. **Service detection** — SSH, HTTP(S), FTP, SMTP, DNS, MySQL, PostgreSQL, Redis, and MongoDB evidence handling.
8. **Version parsing** — common banner formats and natural numeric comparison.
9. **CPE identification** — curated-only mapping; unknown instead of guessing.
10. **NVD integration** — live API, key header, retries, rate-limit handling, validation, pagination cap, caching.
11. **CVE matching** — CPE/vendor/product/version priority and affected-range evaluation.
12. **Confidence engine** — evidence-based 0–100 scoring with confirmation gates.
13. **REST controllers** — scans, services, vulnerabilities, reports, and health.
14. **Reports** — JSON, CSV, self-contained HTML, and lightweight PDF.
15. **Testing** — unit, integration, repository, controller, NVD-parser, report, network, and controlled-accuracy tests.
16. **Documentation** — setup, API examples, limitations, triage, and disclosure.
17. **Security review** — documented in `docs/security-review.md`.

The implementation remains intentionally lightweight. It does not exploit vulnerabilities and does not claim 100% accuracy.
