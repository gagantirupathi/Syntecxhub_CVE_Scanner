# Final Security Review

## Implemented controls

- The API binds to `127.0.0.1` by default.
- Every scan requires `authorizationConfirmed=true`.
- Targets are restricted to localhost, RFC 1918 IPv4, and IPv6 unique-local ranges.
- Arbitrary hostnames and URLs are rejected to reduce SSRF and DNS-rebinding risk.
- Link-local addresses are disabled by default.
- Ports are validated as 1–65535, deduplicated, and capped at 128 per request.
- TCP concurrency and connect/read/request timeouts are bounded.
- Scan creation is rate-limited per API client address.
- Banner data is size-limited and control characters are sanitized.
- HTTP probing uses only `HEAD /`, does not crawl, and does not follow redirects.
- Redis, PostgreSQL, DNS, and MongoDB checks use small standard protocol messages only on their conventional ports.
- NVD requests use a fixed configured HTTPS base endpoint, strict timeouts, bounded retries, rate-limit handling, response validation, pagination caps, and an in-memory TTL cache.
- API keys and database credentials come from environment variables.
- Logs do not print NVD keys or database passwords.
- CVE IDs and CVSS values are accepted only from validated NVD response fields.
- NVD failure returns `CVE_LOOKUP_UNAVAILABLE`; no CVEs are fabricated.
- Reports explicitly identify PROJECT RISK PRIORITY as non-CVSS.
- No exploit execution, brute force, credential guessing, persistence, privilege escalation, crawling, arbitrary URL fetching, or denial-of-service behavior is implemented.

## Residual risks and operational guidance

- Run the API as an unprivileged operating-system user.
- Keep `SERVER_ADDRESS=127.0.0.1` unless remote API access is explicitly required and protected by an authenticated reverse proxy/firewall.
- Use a dedicated least-privilege PostgreSQL account and encrypted database connections outside a single-host lab.
- Rotate the NVD API key if exposed.
- Do not increase concurrency, port limits, or timeouts without assessing lab capacity and authorization scope.
- Back up and protect reports because banners and network inventory can be sensitive.
- Curated CPE mappings require periodic review against the NVD CPE Dictionary.
- Real-world findings always require vendor-advisory and package-revision validation.
