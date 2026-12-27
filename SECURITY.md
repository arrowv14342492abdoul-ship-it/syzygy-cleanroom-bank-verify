# Security Policy (`@syzygy-pqc/cleanroom-bank-verify`)

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.0.x` | Yes |

## Reporting a Vulnerability

Please report cryptographic, parsing, or policy-gate vulnerabilities via coordinated disclosure to **`security@syzygy-pqc.eu`**. Do **not** open public GitHub issues for unpatched security defects.

## Statutory Confidentiality & Zero-Network Boundary

1. **100% Offline Deterministic Execution:** `@syzygy-pqc/cleanroom-bank-verify` performs zero outbound network requests and zero telemetry collection.
2. **Statutory Secrecy Firewalls (`31 U.S.C. §5318(g)(2)` & `26 U.S.C. §6103`):** Never include live Suspicious Activity Report (SAR) existence indicators, raw customer PII, or federal/sovereign tax-return payloads in bug reports or verification fixtures.
3. **Zero Sanctions Circumvention:** This package strictly enforces `HTTP 451 / 403` hard-blocks on legally restricted messaging and card rails (`SPFS`, `Mir`/`NSPK`, Iran `SEPAM`/`Shetab`, DPRK). Pull requests seeking to bypass or weaken sanctions verification rules will be rejected unconditionally.
