# `@syzygy-pqc/cleanroom-bank-verify` (`v1.1.0`)

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fcleanroom-bank-verify?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/cleanroom-bank-verify)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=cleanroom-bank-verify&cliff=eic-aml-genius-jan&sku=syz-clean-core-pro-mo)
<!-- SYZYGY_W87_BADGES_END -->

**Apache-2.0 Open-Core (`€0 Forever`) Offline Verifier CLI & ESM SDK for Sovereign Clean-Room Banking, Assume-Breach Cutover, Global Multi-Rail RTGS `LSM` / Atomic FX `PvP` / `T+1` `DvP`, Real FIPS 204 `ML-DSA-87` + FIPS 205 `SLH-DSA-256s` Custody Verification & Crisis Continuity (`30` Deterministic Rules: `BNK-001`..`BNK-030`).**

- **License & Supply-Chain Footprint:** Apache-2.0 (`€0 Forever`). Depends **exclusively** on `@noble/post-quantum` (`^0.8.0`, 1 audited cryptographic dependency for real FIPS 204 `ML-DSA-87` & FIPS 205 `SLH-DSA-SHAKE-256s` / `SLH-DSA-SHA2-256s` verification) and Node.js `>= 22.0.0` built-ins (`node:crypto`, `BigInt`, `node:fs`). GitHub Action ships pre-bundled in `dist/syzygy-bank-verify.bundle.mjs` for 100% offline Node 24 execution.
- **Standalone Dual-Entity Publishers:** Maintained under standalone EU entity **Syzygy Holdings B.V.** (Netherlands · 100% EU ITAR-Free) and independent standalone US entity **Syzygy Defense, Inc.** (Delaware, US · Zero FOCI · zero shared equity).
- **Outputs:** Deterministic JSON verdicts, **OASIS SARIF 2.1.0** (`executionSuccessful: true` per §3.20.14), and **dynamic OWASP CycloneDX 1.6 CBOM** strictly derived from audited bundle algorithms (separating **`NSA CNSA 2.0 FAQ v2.2`** from orthogonal **NIST `FIPS 205 SLH-DSA-256s`** archival Merkle roots).

---

## Quickstart (`yarn` Only)

```bash
yarn add @syzygy-pqc/cleanroom-bank-verify

# 1. Run offline 60-vector golden + adversarial selftest (real ML-DSA-87 + SLH-DSA-256s verify)
yarn syzygy-bank-verify selftest

# 2. Audit a clean-room banking attestation bundle and emit SARIF 2.1.0 + dynamic CycloneDX 1.6 CBOM
yarn syzygy-bank-verify audit \
  --bundle=./bank_attestation.json \
  --pillar=all \
  --jurisdiction=global \
  --sarif=./cleanroom-bank.sarif \
  --cbom=./cleanroom-bank.cdx.json \
  --strict

# 3. Inspect all 30 deterministic rules (BNK-001..BNK-030)
yarn syzygy-bank-verify rules --json
```

### Programmatic ESM Usage

```js
import { auditCleanroomBankBundle, runSelfTest, RULES_CATALOG } from '@syzygy-pqc/cleanroom-bank-verify';

const selfCheck = runSelfTest();
console.log(selfCheck.summary); // 60/60 deterministic PASS/FAIL checks verified

const report = auditCleanroomBankBundle(bundleJson, { pillar: 'all', jurisdiction: 'eu', strict: true });
const sarif = report.toSarif210();
const cbom = report.toCycloneDx16Cbom();
```

---

## Five Verification Pillars (`30` Rules: `BNK-001`..`BNK-030`)

| Pillar | Studio Alignment | Rules | Core Deterministic Guarantees |
| :--- | :--- | :---: | :--- |
| **Pillar 1 (`core`)** | `#209 CLEAN-CORE-128` | `BNK-001`..`BNK-006` | `BigInt` (`int128`) double-entry `0n` conservation + `samplePostings <= total` check, `SHA-3-512` Merkle Sum Tree inclusion with `INT128_MAX` overflow guard, `HotStuff-2` BFT-in-TEE quorum, Goldilocks 64q FRI ZK-STARK (`<4.7 ms`, `0` PII), WAL OOB checksums (`RPO = 0`), and `0n` unlicensed reserve minting. |
| **Pillar 2 (`cutover`)** | `#210 ASSUME-BREACH-CUTOVER` | `BNK-007`..`BNK-012` | Hardware EAL7+ one-way optical diode, 3-way external truth reconciliation (`FS-ISAC Resilience Congress (Sheltered Harbor specification)` WORM + CB `camt.053` + CSD/Card/MoMo = `0n`), `GREEN`/`AMBER`/`RED` triage (`0` unlawful insured-deposit haircuts), `[1, 10, 50, 100]` `UETR` switchover (`<=30 s` rollback), `SHADOW-TRAP`, and 3-way `Div #21 ↔ Div #19 (§5318(g)(2)) ↔ Div #20 (§6103)` statutory air-gap. |
| **Pillar 3 (`rails`)** | `#211 GLOBAL-MULTI-RAIL-LSM` | `BNK-013`..`BNK-018` | 12-corridor exact `BigInt` `CYCLE-LP-LSM` + independent FIFO counterfactual simulation (`0n` net residual, zero `>2^53` precision loss), atomic FX `PvP` (`0n` Herstatt risk), `2027-10-11` EU/UK/CH `T+1` `DvP`, real XXE-safe ISO 20022 `pacs.008`/`camt.053` XML + `IBAN` Mod-97 + `BIC` + `LEI` Mod-97 + `UUIDv4 UETR` validation, `MoMo_TRUST_ESCROW` `0n`-cent conservation, and non-overridable `HTTP 451/403` sanctions hard-blocks (`SPFS`, `Mir`/`NSPK`, Iran `SEPAM`/`Shetab`, DPRK) + `SYZ-POLICY-CN` `CIPS` dual-entity partition. |
| **Pillar 4 (`custody`)** | `#212 AEGIS-PROACTIVE-CUSTODY` | `BNK-019`..`BNK-024` | Real `@noble/post-quantum` FIPS 204 `ML-DSA-87` cryptographic verification on `OSIP` intent proofs (`4,627 B`, rejects zero-sig payloads!), real FIPS 204 `ML-DSA-87` + FIPS 205 `SLH-DSA-256s` (`29,792 B`) Two-Tier PQC signature verification, strict `NSA CNSA 2.0 FAQ v2.2` vs. orthogonal `FIPS 205 SLH-DSA-256s` CBOM separation, `Aegis` `t-of-n` `60 s` proactive refresh + `<18.4 us` cryo-crowbar (`-55°C`..`-40°C`) + `BCH >= 256 bits`, `MTC-CA`, and `PKCS #11 v3.2` non-extractable keys. |
| **Pillar 5 (`crisis`)** | `#213 CRISIS-CONTINUITY-OFFLINE` | `BNK-025`..`BNK-030` | **`FS-ISAC Resilience Congress (Sheltered Harbor specification)`** `<24 h` golden recovery & WORM (`0n` drift), Basel III `LCR >= 100%` & `NSFR >= 100%`, hardware-bounded offline caps + enacted-vs-proposed law separation (`COM(2023) 369`, `91 FR 30627`, `89 FR 80135`, pending OJ L `PSD3/PSR`), jurisdiction-aware operational resilience mapping (`EU DORA`, UK `PS21/3` & `CTP`, `FINMA 2023/1`, `APRA CPS 230`, `MAS TRM`, `HKMA OR-2`, `OSFI E-21`), `GDPR Art. 22` HITL, and standalone dual-entity Zero-FOCI governance. |

---

## CLI Exit Codes

- `0`: `PASS` (all evaluated rules passed)
- `2`: `FAIL` (one or more `CRITICAL`/`HIGH` rule violations, or any non-`PASS` finding with `--strict`)
- `3`: `WARN` (advisory `MEDIUM` findings only when `--strict` is not enabled)
- `64`: `CLI_USAGE_ERROR`

## Local Verification

```bash
node --test test/cleanroomBankVerify.test.mjs
node bin/syzygy-bank-verify.mjs selftest
```

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions (Node 24 Offline Bundle), SARIF 2.1.0 / Dynamic CycloneDX 1.6 CBOM | **€0 Forever** | `yarn add @syzygy-pqc/cleanroom-bank-verify` |
| **Pro Commercial (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €1,950/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=cleanroom-bank-verify&cliff=eic-aml-genius-jan&sku=syz-clean-core-pro-mo) |
| **Enterprise Suite (`SYZ-CLEAN-CORE-OS Enterprise`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=cleanroom-bank-verify&cliff=eic-aml-genius-jan&sku=syz-clean-core-pro-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/bank-merkle-3way-reconcile`) | **Micro-metered** | [`bank-merkle-3way-reconcile`](https://syzygy-pqc.eu/api/x402/invoke/bank-merkle-3way-reconcile) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
