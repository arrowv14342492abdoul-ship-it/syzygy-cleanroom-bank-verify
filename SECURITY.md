# Security Policy (`@syzygy-pqc/cleanroom-bank-verify`)

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.1.x` | Yes |
| `1.0.x` | Upgrade to `1.1.0` |

## Reporting a Vulnerability

Please report cryptographic, XML parsing, or policy-gate vulnerabilities via coordinated disclosure to **`security@syzygy-pqc.eu`**. Do **not** open public GitHub issues for unpatched security defects.

## Supply-Chain & Zero-Network Boundary

1. **Single Audited Cryptographic Dependency (`deps = 1`):** `@syzygy-pqc/cleanroom-bank-verify` depends exclusively on `@noble/post-quantum` (`^0.8.0`) for real FIPS 204 `ML-DSA-87` and FIPS 205 `SLH-DSA-256s` signature verification plus Node.js `>= 22.0.0` built-ins. Zero network clients, zero telemetry SDKs, and zero outbound requests.
2. **XXE-Safe ISO 20022 XML Validation:** Any `pacs.008` / `camt.053` XML input containing `<!DOCTYPE` or `<!ENTITY` declarations is rejected fail-closed.
3. **Statutory Secrecy Firewalls (`31 U.S.C. §5318(g)(2)` & `26 U.S.C. §6103`):** Never include live Suspicious Activity Report (SAR) existence indicators, raw customer PII, or sovereign tax-return payloads in bug reports or verification fixtures.
4. **Zero Sanctions Circumvention:** This package strictly enforces `HTTP 451 / 403` hard-blocks on legally restricted messaging and card rails (`SPFS`, `Mir`/`NSPK`, Iran `SEPAM`/`Shetab`, DPRK). Pull requests seeking to bypass or weaken sanctions verification rules will be rejected unconditionally.
