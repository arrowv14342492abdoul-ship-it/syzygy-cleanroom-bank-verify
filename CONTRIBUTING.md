# Contributing to `@syzygy-pqc/cleanroom-bank-verify`

Thank you for contributing to SYZYGY's `€0 Forever` Apache-2.0 Sovereign Clean-Room Banking verifier!

## Mandatory Invariants

1. **Zero Runtime Dependencies:** `package.json` MUST keep `"dependencies": {}` using built-in Node.js (`>= 18.0.0`) ESM APIs (`node:crypto`, `node:fs`, `BigInt`) only.
2. **Deterministic Minor-Unit Math:** All balance, Merkle Sum Tree, RTGS `LSM`, `MoMo_TRUST_ESCROW`, and recovery-drift calculations MUST use exact `BigInt` (`int128`-safe) integer arithmetic — never floating-point money rounding.
3. **Strict Statutory Honesty:**
   - Cite **`FS-ISAC Resilience Congress (Sheltered Harbor specification)`** consistently.
   - Never classify pending proposals (`COM(2023) 369`, `91 FR 30627`, `89 FR 80135`, pending OJ L `PSD3/PSR`) as enacted law.
   - Never classify NIST `FIPS 205 SLH-DSA` inside `NSA CNSA 2.0` (`FAQ v2.2`); keep it explicitly tagged as orthogonal archival defense-in-depth.
4. **Testing & Tooling:** Use `yarn` or `node` directly. Run `node --test test/cleanroomBankVerify.test.mjs` and `node bin/syzygy-bank-verify.mjs selftest` before submitting a PR.
5. **Developer Certificate of Origin (DCO):** Sign commits (`git commit -s`) confirming your contribution is submitted under the Apache License 2.0.
