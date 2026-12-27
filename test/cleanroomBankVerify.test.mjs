/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * 64-Assertion Deterministic Node 22 Test Suite for @syzygy-pqc/cleanroom-bank-verify@1.0.0:
 *   - 30 Golden PASS Assertions (BNK-001..BNK-030)
 *   - 30 Targeted Adversarial FAIL Assertions (BNK-001..BNK-030)
 *   - 4 Integration / Schema / Governance Assertions (CLI selftest, SARIF 2.1.0, CycloneDX 1.6 CBOM CNSA-vs-FIPS205, Zero Runtime Dependencies)
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  auditCleanroomBankBundle,
  createAdversarialMutations,
  createGoldenCleanroomBankBundle,
  GLOBAL_CORRIDOR_MATRIX,
  RULES_CATALOG,
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, '..');

const GOLDEN_BUNDLE = createGoldenCleanroomBankBundle();
const GOLDEN_REPORT = auditCleanroomBankBundle(GOLDEN_BUNDLE, { strict: true });

// ── 1. 30 Individual Golden PASS Assertions (BNK-001..BNK-030) ──
for (const rule of RULES_CATALOG) {
  test(`[PASS] ${rule.id} (${rule.pillar}/${rule.studio}) — ${rule.title}`, () => {
    const f = GOLDEN_REPORT.findings.find((item) => item.ruleId === rule.id);
    assert.ok(f, `Expected finding for ${rule.id}`);
    assert.equal(f.status, 'PASS', `${rule.id} unexpectedly failed: ${f.message}`);
  });
}

// ── 2. 30 Individual Adversarial FAIL Assertions (BNK-001..BNK-030) ──
const MUTATIONS = createAdversarialMutations();
for (const mut of MUTATIONS) {
  test(`[FAIL] ${mut.ruleId} adversarial vector — ${mut.label}`, () => {
    const mutated = structuredClone(GOLDEN_BUNDLE);
    mut.mutate(mutated);
    const res = auditCleanroomBankBundle(mutated, { strict: true });
    assert.equal(res.status, 'FAIL', `Expected overall status FAIL for ${mut.ruleId}`);
    const f = res.findings.find((item) => item.ruleId === mut.ruleId);
    assert.ok(f, `Missing finding for ${mut.ruleId}`);
    assert.equal(f.status, 'FAIL', `Expected ${mut.ruleId} to FAIL on "${mut.label}"`);
  });
}

// ── 3. Integration, Output Schemas & Zero-Dependency Invariants (4 Tests -> 64 Total) ──
test('[INTEGRATION] Zero runtime dependencies & 12 canonical global corridors locked', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
  assert.equal(Object.keys(pkg.dependencies ?? {}).length, 0);
  assert.equal(pkg.license, 'Apache-2.0');
  assert.equal(RULES_CATALOG.length, 30);
  assert.equal(GLOBAL_CORRIDOR_MATRIX.length, 12);
});

test('[SCHEMA] OASIS SARIF 2.1.0 output contract verified (0 results on golden, 1 error on failure)', () => {
  const sarifPass = GOLDEN_REPORT.toSarif210();
  assert.equal(sarifPass.version, '2.1.0');
  assert.equal(sarifPass.runs[0].tool.driver.rules.length, 30);
  assert.equal(sarifPass.runs[0].results.length, 0);

  const bad = structuredClone(GOLDEN_BUNDLE);
  bad.core.unlicensedReserveMintMinor = '500';
  const sarifFail = auditCleanroomBankBundle(bad, { strict: true }).toSarif210();
  assert.ok(sarifFail.runs[0].results.some((r) => r.ruleId === 'BNK-006' && r.level === 'error'));
});

test('[SCHEMA] OWASP CycloneDX 1.6 CBOM strictly separates NSA CNSA 2.0 vs orthogonal FIPS 205 SLH-DSA', () => {
  const cbom = GOLDEN_REPORT.toCycloneDx16Cbom();
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
  const mlDsa = cbom.components.find((c) => c.name === 'ML-DSA-87');
  const slhDsa = cbom.components.find((c) => c.name === 'SLH-DSA-SHAKE-256s');
  assert.ok(mlDsa && slhDsa);
  assert.equal(
    mlDsa.properties.find((p) => p.name === 'syzygy:suite-classification')?.value,
    'NSA_CNSA_2_0_APPROVED',
  );
  assert.equal(
    slhDsa.properties.find((p) => p.name === 'syzygy:suite-classification')?.value,
    'NIST_FIPS_205_ORTHOGONAL_ARCHIVAL_NOT_CNSA_2_0',
  );
});

test('[CLI] Executable bin/syzygy-bank-verify.mjs selftest & rules subcommands succeed offline', () => {
  const binPath = path.join(PKG_ROOT, 'bin', 'syzygy-bank-verify.mjs');
  const selfOut = execFileSync(process.execPath, [binPath, 'selftest'], { encoding: 'utf8' });
  const parsed = JSON.parse(selfOut);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.goldenPassCount, 30);
  assert.equal(parsed.adversarialCaught, 30);
  assert.equal(parsed.totalVectorsVerified, 60);

  const rulesOut = execFileSync(process.execPath, [binPath, 'rules', '--json'], { encoding: 'utf8' });
  assert.equal(JSON.parse(rulesOut).length, 30);
});
