# Responsible Disclosure and Vulnerability Triage

## Core principle

A scanner finding is not automatically proof of exploitation. It is evidence that a detected product/version may intersect an affected range published by a vulnerability-intelligence source.

## Responsible disclosure process

1. **Identify** — record the service, product, version, target, date, and source.
2. **Validate** — reproduce the detection safely and compare it with the vendor advisory and installed package metadata.
3. **Document** — preserve non-sensitive evidence, confidence, affected range, assumptions, and limitations.
4. **Report** — privately notify the system owner or their published security contact.
5. **Remediate** — update, apply a vendor patch, disable the service, or reduce exposure as appropriate.
6. **Retest** — repeat the safe detection after remediation and retain the result.
7. **Disclose responsibly** — coordinate timing with the owner; do not publish secrets, personal data, credentials, or unnecessarily actionable exploitation details.

## Triage workflow

Detection → Validation → Confirmation → Risk Assessment → Prioritization → Remediation → Retesting

For every finding ask:

- **What was detected?** Review host, port, protocol, product, version, and CPE status.
- **Why could it be vulnerable?** Review the NVD description and affected version range.
- **What evidence exists?** Review the exact banner/header/protocol response and NVD source URL.
- **How confident is the scanner?** Review numeric score and CONFIRMED/HIGH/MEDIUM/LOW/UNKNOWN label.
- **What should the administrator verify?** Check package revision, vendor advisory, enabled features, runtime configuration, and whether the vulnerable code path is present.
- **What remediation should be considered?** Prefer the vendor-supported fixed version or security update; otherwise reduce exposure or disable the service.

## Confidence interpretation

- **CONFIRMED** means the scanner has exact CPE/product/version evidence and an NVD affected-range match. It does not mean exploitation occurred.
- **HIGH CONFIDENCE** means strong evidence exists but at least one confirmation condition is absent.
- **MEDIUM CONFIDENCE** means multiple indicators exist but important ambiguity remains.
- **LOW CONFIDENCE** is a possible match that requires substantial manual validation.
- **UNKNOWN** means the available evidence is insufficient to confirm the finding.
