/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * 78-Assertion Deterministic Node 22/24 Test Suite for @syzygy-pqc/cleanroom-bank-verify@1.1.0:
 *   - 30 Golden PASS Assertions (BNK-001..BNK-030) with REAL ML-DSA-87 + SLH-DSA-256s + ISO 20022 XML
 *   - 30 Targeted Adversarial FAIL Assertions (BNK-001..BNK-030)
 *   - 18 Wave 89 P0/P1 Adversarial Hardening, Dynamic CBOM, SARIF §3.20.14, XML/XXE, BigInt & CLI Tests
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  auditCleanroomBankBundle,
  buildMerkleSumTree,
  createAdversarialMutations,
  createGoldenCleanroomBankBundle,
  GLOBAL_CORRIDOR_MATRIX,
  parseAndValidateIso20022Xml,
  RULES_CATALOG,
  verifyBicSwift,
  verifyCycleLpLsmBatch,
  verifyDoubleEntryInt128,
  verifyIbanMod97,
  verifyOsipIntentProof,
  verifyTwoTierPqcEnvelope,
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

// ── 3. Integration, Real PQC Crypto, Dynamic CBOM, SARIF §3.20.14, XML/XXE & BigInt Tests (18 Tests -> 78 Total) ──
test('[INTEGRATION] Single audited dependency (@noble/post-quantum) & 12 corridors locked', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.version, '1.1.0');
  assert.deepEqual(Object.keys(pkg.dependencies ?? {}), ['@noble/post-quantum']);
  assert.equal(pkg.license, 'Apache-2.0');
  assert.equal(RULES_CATALOG.length, 30);
  assert.equal(GLOBAL_CORRIDOR_MATRIX.length, 12);
});

test('[P0-CRYPTO] verifyOsipIntentProof rejects unsigned zero-signature OSIP bundles fail-closed', () => {
  const wire = 'FORGED_WIRE_NO_SIG';
  const h = crypto.createHash('sha3-512').update(wire).digest('hex');
  const res = verifyOsipIntentProof({
    canonicalWirePayload: wire,
    wirePayloadSha3_512Hex: h,
    outOfBandIntentHashHex: h,
    userOrTreasuryDeviceAttested: true,
    outOfBandChannelIsolatedFromGateway: true,
    signatureAlgorithm: 'ML-DSA-87',
  });
  assert.equal(res.valid, false);
  assert.equal(res.mlDsa87SignatureValid, false);
});

test('[P0-CRYPTO] verifyOsipIntentProof rejects 1-byte tampered ML-DSA-87 signature', () => {
  const tampered = structuredClone(GOLDEN_BUNDLE.custody.osip);
  const raw = Buffer.from(tampered.osipSignatureB64Url, 'base64url');
  raw[17] ^= 0xff;
  tampered.osipSignatureB64Url = raw.toString('base64url');
  const res = verifyOsipIntentProof(tampered);
  assert.equal(res.valid, false);
  assert.equal(res.mlDsa87SignatureValid, false);
});

test('[P0-CRYPTO] verifyTwoTierPqcEnvelope rejects 1-byte tampered inline ML-DSA-87 signature', () => {
  const tampered = structuredClone(GOLDEN_BUNDLE.custody.twoTierPqc);
  const raw = Buffer.from(tampered.inlineSignatureB64Url, 'base64url');
  raw[42] ^= 0x01;
  tampered.inlineSignatureB64Url = raw.toString('base64url');
  const res = verifyTwoTierPqcEnvelope(tampered);
  assert.equal(res.valid, false);
  assert.equal(res.inlineOk, false);
});

test('[P0-CRYPTO] verifyTwoTierPqcEnvelope rejects 1-byte tampered archival SLH-DSA-SHAKE-256s signature', () => {
  const tampered = structuredClone(GOLDEN_BUNDLE.custody.twoTierPqc);
  const raw = Buffer.from(tampered.archivalSignatureB64Url, 'base64url');
  raw[1024] ^= 0x80;
  tampered.archivalSignatureB64Url = raw.toString('base64url');
  const res = verifyTwoTierPqcEnvelope(tampered);
  assert.equal(res.valid, false);
  assert.equal(res.archivalOk, false);
});

test('[P0-CBOM] Dynamic CycloneDX 1.6 CBOM emits 0 components on empty bundle and reflects weak RSA-1024', () => {
  const emptyCbom = auditCleanroomBankBundle({}).toCycloneDx16Cbom();
  assert.equal(emptyCbom.bomFormat, 'CycloneDX');
  assert.equal(emptyCbom.specVersion, '1.6');
  assert.equal(emptyCbom.components.length, 0);

  const rsaCbom = auditCleanroomBankBundle({
    custody: { algorithms: [{ name: 'RSA-1024', classification: 'LEGACY_WEAK' }] },
  }).toCycloneDx16Cbom();
  assert.equal(rsaCbom.components.length, 1);
  assert.equal(rsaCbom.components[0].name, 'RSA-1024');
  assert.equal(rsaCbom.components[0].cryptoProperties.algorithmProperties.nistQuantumSecurityLevel, 0);
  assert.equal(rsaCbom.components.some((c) => c.name === 'ML-DSA-87'), false);
});

test('[P0-CBOM] Golden CycloneDX 1.6 CBOM separates CNSA 2.0 vs FIPS 205 SLH-DSA with valid OIDs & enum', () => {
  const cbom = GOLDEN_REPORT.toCycloneDx16Cbom();
  const validCdxFuncs = new Set(['generate', 'keygen', 'encrypt', 'decrypt', 'digest', 'tag', 'keyderive', 'sign', 'verify', 'encapsulate', 'decapsulate', 'other', 'unknown']);
  const mlDsa = cbom.components.find((c) => c.name === 'ML-DSA-87');
  const slhDsa = cbom.components.find((c) => c.name === 'SLH-DSA-SHAKE-256s');
  assert.ok(mlDsa && slhDsa);
  assert.equal(slhDsa.cryptoProperties.oid, '2.16.840.1.101.3.4.3.30');
  assert.equal(mlDsa.properties.find((p) => p.name === 'syzygy:suite-classification')?.value, 'NSA_CNSA_2_0_APPROVED');
  assert.equal(slhDsa.properties.find((p) => p.name === 'syzygy:suite-classification')?.value, 'NIST_FIPS_205_ORTHOGONAL_ARCHIVAL_NOT_CNSA_2_0');
  for (const c of cbom.components) {
    const funcs = c.cryptoProperties?.algorithmProperties?.cryptoFunctions || [];
    for (const fn of funcs) assert.ok(validCdxFuncs.has(fn), `Illegal CycloneDX cryptoFunction: ${fn}`);
  }
});

test('[P0-XML] ISO 20022 parser rejects XXE DOCTYPE/ENTITY, unstructured AdrLine, bad IBAN & bad BIC', () => {
  assert.equal(verifyIbanMod97('NL91ABNA0417164300'), true);
  assert.equal(verifyIbanMod97('NL00ABNA0417164300'), false);
  assert.equal(verifyBicSwift('ABNANL2A'), true);
  assert.equal(verifyBicSwift('INVALID!'), false);

  const xxe = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Document><FIToFICstmrCdtTrf/></Document>';
  const xxeRes = parseAndValidateIso20022Xml(xxe);
  assert.equal(xxeRes.valid, false);
  assert.ok(xxeRes.errors.includes('XXE_DOCTYPE_OR_ENTITY_FORBIDDEN'));

  const mutated = structuredClone(GOLDEN_BUNDLE);
  mutated.rails.iso20022Message.pacs008Xml = mutated.rails.iso20022Message.pacs008Xml.replace(
    '<StrtNm>Gustav Mahlerlaan 10</StrtNm>',
    '<AdrLine>Unstructured Line</AdrLine>',
  );
  const res = auditCleanroomBankBundle(mutated);
  assert.equal(res.findings.find((f) => f.ruleId === 'BNK-016')?.status, 'FAIL');
});

test('[P1-MATH] hashMerkleSumNode throws RangeError on signed int128 overflow', () => {
  const max128 = ((1n << 127n) - 1n).toString();
  assert.throws(() => {
    buildMerkleSumTree([
      { accountId: 'A', balanceMinor: max128 },
      { accountId: 'B', balanceMinor: max128 },
    ]);
  }, RangeError);
});

test('[P1-MATH] verifyDoubleEntryInt128 rejects samplePostings exceeding totalDebitsMinor', () => {
  const res = verifyDoubleEntryInt128({
    totalDebitsMinor: '100',
    totalCreditsMinor: '100',
    samplePostings: [{ debitMinor: '999', creditMinor: '999' }],
  });
  assert.equal(res.valid, false);
  assert.equal(res.postingsValid, false);
});

test('[P1-MATH] verifyCycleLpLsmBatch preserves exact BigInt ratio above 2^53 & computes FIFO counterfactual', () => {
  const huge = (1n << 120n).toString();
  const res = verifyCycleLpLsmBatch({
    algorithm: 'CYCLE_PLUS_LP',
    settledValuePct: 100,
    fifoBaselinePct: 50,
    greedyLargestDropperPct: 70,
    corridors: [{
      corridorId: 'COR-BIGINT',
      banks: [
        { bankId: 'A', openingLiquidityMinor: '0' },
        { bankId: 'B', openingLiquidityMinor: '0' },
      ],
      settledWires: [
        { id: 'w1', from: 'A', to: 'B', amountMinor: huge },
        { id: 'w2', from: 'B', to: 'A', amountMinor: huge },
      ],
    }],
  });
  assert.equal(res.valid, true);
  assert.equal(res.liquiditySavedPct, 100);
  assert.equal(res.simulatedFifoSettledMinor, '0');
});

test('[P1-SARIF] OASIS SARIF 2.1.0 §3.20.14 sets executionSuccessful: true even when policy rules FAIL', () => {
  const sarifPass = GOLDEN_REPORT.toSarif210();
  assert.equal(sarifPass.version, '2.1.0');
  assert.equal(sarifPass.runs[0].invocations[0].executionSuccessful, true);
  assert.equal(sarifPass.runs[0].results.length, 0);

  const bad = structuredClone(GOLDEN_BUNDLE);
  bad.core.unlicensedReserveMintMinor = '500';
  const sarifFail = auditCleanroomBankBundle(bad, { strict: true }).toSarif210();
  assert.equal(sarifFail.runs[0].invocations[0].executionSuccessful, true);
  assert.ok(sarifFail.runs[0].results.some((r) => r.ruleId === 'BNK-006' && r.level === 'error'));
});

test('[P1-JURISDICTION] --jurisdiction scopes BNK-028 operational resilience frameworks cleanly', () => {
  const euOnly = structuredClone(GOLDEN_BUNDLE);
  euOnly.crisis.resilienceMapping.frameworksCovered = ['EU_DORA'];
  const globalRes = auditCleanroomBankBundle(euOnly, { jurisdiction: 'global' });
  const euRes = auditCleanroomBankBundle(euOnly, { jurisdiction: 'eu' });
  assert.equal(globalRes.findings.find((f) => f.ruleId === 'BNK-028')?.status, 'FAIL');
  assert.equal(euRes.findings.find((f) => f.ruleId === 'BNK-028')?.status, 'PASS');
});

test('[P1-CRYO] BNK-022 accepts -55 C nominal and -50 C conservative trip, rejects late -80 C', () => {
  const minus50 = structuredClone(GOLDEN_BUNDLE);
  minus50.custody.aegisHsm.cryoTripTempC = -50;
  assert.equal(auditCleanroomBankBundle(minus50).findings.find((f) => f.ruleId === 'BNK-022')?.status, 'PASS');

  const minus80 = structuredClone(GOLDEN_BUNDLE);
  minus80.custody.aegisHsm.cryoTripTempC = -80;
  assert.equal(auditCleanroomBankBundle(minus80).findings.find((f) => f.ruleId === 'BNK-022')?.status, 'FAIL');
});

test('[CLI] Executable bin/syzygy-bank-verify.mjs selftest, rules & --bundle=<path> (= syntax) work offline', () => {
  const binPath = path.join(PKG_ROOT, 'bin', 'syzygy-bank-verify.mjs');
  const selfOut = execFileSync(process.execPath, [binPath, 'selftest'], { encoding: 'utf8' });
  const parsed = JSON.parse(selfOut);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.packageVersion, '1.1.0');
  assert.equal(parsed.totalVectorsVerified, 60);

  const rulesOut = execFileSync(process.execPath, [binPath, 'rules', '--json'], { encoding: 'utf8' });
  assert.equal(JSON.parse(rulesOut).length, 30);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-bank-cli-'));
  try {
    const bundlePath = path.join(tmpDir, 'golden.json');
    const sarifPath = path.join(tmpDir, 'out.sarif');
    const cbomPath = path.join(tmpDir, 'out.cdx.json');
    fs.writeFileSync(bundlePath, JSON.stringify(GOLDEN_BUNDLE), 'utf8');
    const auditOut = execFileSync(
      process.execPath,
      [binPath, 'audit', `--bundle=${bundlePath}`, `--sarif=${sarifPath}`, `--cbom=${cbomPath}`, '--jurisdiction=eu', '--strict', '--json'],
      { encoding: 'utf8' },
    );
    const auditJson = JSON.parse(auditOut);
    assert.equal(auditJson.status, 'PASS');
    assert.equal(auditJson.passed, 30);
    assert.ok(fs.existsSync(sarifPath) && fs.existsSync(cbomPath));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('[CLI] Missing --bundle exits 64 cleanly', () => {
  const binPath = path.join(PKG_ROOT, 'bin', 'syzygy-bank-verify.mjs');
  let exitCode = 0;
  try {
    execFileSync(process.execPath, [binPath, 'audit'], { encoding: 'utf8', stdio: 'pipe' });
  } catch (err) {
    exitCode = err.status;
  }
  assert.equal(exitCode, 64);
});

test('[BUNDLE] Pre-bundled offline dist/syzygy-bank-verify.bundle.mjs executes selftest cleanly', () => {
  const distBin = path.join(PKG_ROOT, 'dist', 'syzygy-bank-verify.bundle.mjs');
  assert.ok(fs.existsSync(distBin), 'Expected pre-bundled dist/syzygy-bank-verify.bundle.mjs');
  const out = execFileSync(process.execPath, [distBin, 'selftest'], { encoding: 'utf8' });
  const parsed = JSON.parse(out);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.totalVectorsVerified, 60);
});

test('[FIXTURE] Disk valid_golden_bank_bundle.json passes all 30 strict rules', () => {
  const diskBundle = JSON.parse(
    fs.readFileSync(path.join(PKG_ROOT, 'test', 'fixtures', 'valid_golden_bank_bundle.json'), 'utf8'),
  );
  const res = auditCleanroomBankBundle(diskBundle, { strict: true });
  assert.equal(res.status, 'PASS');
  assert.equal(res.passed, 30);
});
