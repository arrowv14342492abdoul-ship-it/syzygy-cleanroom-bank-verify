/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/cleanroom-bank-verify v1.1.0 — Public ESM SDK Entrypoint.
 * Depends exclusively on `@noble/post-quantum` and Node.js 22+ built-ins · €0 Forever Apache-2.0.
 */

import { PILLAR_IDS, RULES_CATALOG } from './rules/catalog.mjs';
import { evaluatePillar1CleanCore } from './rules/pillar1_cleanCore.mjs';
import { evaluatePillar2Cutover } from './rules/pillar2_cutover.mjs';
import { evaluatePillar3GlobalRails } from './rules/pillar3_globalRails.mjs';
import { evaluatePillar4AegisCustody } from './rules/pillar4_aegisCustody.mjs';
import { evaluatePillar5CrisisResilience } from './rules/pillar5_crisisResilience.mjs';
import { formatSarif210 } from './formatters/sarif210.mjs';
import { formatCycloneDx16Cbom } from './formatters/cyclonedx16Cbom.mjs';
import {
  createAdversarialMutations,
  createGoldenCleanroomBankBundle,
} from './fixtures/embeddedVectors.mjs';

export { PILLAR_IDS, RULES_CATALOG } from './rules/catalog.mjs';
export {
  GLOBAL_CORRIDOR_MATRIX,
  SANCTIONED_RAIL_BLOCKLIST,
  evaluateRailPolicyGate,
  parseAndValidateIso20022Xml,
  verifyBicSwift,
  verifyIbanMod97,
  verifyLeiMod97,
} from './rails/globalCorridorMatrix.mjs';
export {
  buildMerkleSumTree,
  createMerkleSumProof,
  verifyDoubleEntryInt128,
  verifyMerkleSumProof,
} from './math/int128Ledger.mjs';
export { verifyCycleLpLsmBatch } from './math/cycleLpLsm.mjs';
export {
  computeT1VarReleasePct,
  verifyBaselLcrNsfr,
  verifyMomoTrustEscrow,
} from './math/baselLcrNsfr.mjs';
export {
  classifyCnsa20VsOrthogonal,
  computeDualHashHex,
  signMlDsa87Detached,
  verifyMlDsa87Detached,
  verifySlhDsa256sDetached,
  verifyTwoTierPqcEnvelope,
} from './crypto/twoTierPqcVerify.mjs';
export {
  auditStandaloneDualEntityGovernance,
  auditTriShieldAirGap,
  verifyOsipIntentProof,
} from './crypto/intentAndFirewall.mjs';
export { formatSarif210 } from './formatters/sarif210.mjs';
export { formatCycloneDx16Cbom } from './formatters/cyclonedx16Cbom.mjs';
export {
  createAdversarialMutations,
  createGoldenCleanroomBankBundle,
} from './fixtures/embeddedVectors.mjs';

export const PACKAGE_VERSION = '1.1.0';

export function auditCleanroomBankBundle(bundle, options = {}) {
  const pillarFilter = String(options.pillar || 'all').toLowerCase();
  const jurisdiction = String(options.jurisdiction || 'global').toLowerCase();
  const strict = Boolean(options.strict);
  const bundlePath = String(options.bundlePath || 'cleanroom-bank-bundle.json');

  if (pillarFilter !== 'all' && !PILLAR_IDS.includes(pillarFilter)) {
    throw new Error(`Invalid pillar "${pillarFilter}". Expected one of: all, ${PILLAR_IDS.join(', ')}`);
  }

  const p1 = evaluatePillar1CleanCore(bundle);
  const p2 = evaluatePillar2Cutover(bundle);
  const p3 = evaluatePillar3GlobalRails(bundle);
  const p4 = evaluatePillar4AegisCustody(bundle);
  const p5 = evaluatePillar5CrisisResilience(bundle, { jurisdiction });

  const allFindings = [
    ...p1.findings,
    ...p2.findings,
    ...p3.findings,
    ...p4.findings,
    ...p5.findings,
  ];

  const findings =
    pillarFilter === 'all'
      ? allFindings
      : allFindings.filter((f) => f.pillar === pillarFilter);

  const passed = findings.filter((f) => f.status === 'PASS').length;
  const failed = findings.filter((f) => f.status === 'FAIL').length;
  const warned = findings.filter((f) => f.status === 'WARN').length;

  let status = 'PASS';
  if (failed > 0 || (strict && warned > 0)) {
    status = 'FAIL';
  } else if (warned > 0) {
    status = 'WARN';
  }

  const report = {
    packageName: '@syzygy-pqc/cleanroom-bank-verify',
    packageVersion: PACKAGE_VERSION,
    license: 'Apache-2.0',
    pillarFilter,
    jurisdiction,
    status,
    rulesEvaluated: findings.length,
    passed,
    failed,
    warned,
    auditedAlgorithms: Array.isArray(bundle?.custody?.algorithms) ? bundle.custody.algorithms : [],
    findings,
    metrics: {
      conservationResidualMinorUnits: p1.doubleEntryResidualMinor,
      lsmLiquiditySavedPct: p3.lsmLiquiditySavedPct,
      momoEscrowDriftMinorUnits: p3.momoDriftMinor,
      lcrPostShockPct: p5.lcrPostShockPct,
      nsfrPct: p5.nsfrPct,
      sanctionedRailsBlocked: p3.sanctionedRailsBlocked,
    },
  };

  return {
    ...report,
    toSarif210: () => formatSarif210(report, bundlePath),
    toCycloneDx16Cbom: () => formatCycloneDx16Cbom(report, bundle),
  };
}

/**
 * Runs complete 60-vector offline self-test (30 golden PASS + 30 targeted adversarial FAIL).
 */
export function runSelfTest() {
  const golden = createGoldenCleanroomBankBundle();
  const goldenReport = auditCleanroomBankBundle(golden, { strict: true });
  const goldenPassCount = goldenReport.passed;

  const mutations = createAdversarialMutations();
  let adversarialCaught = 0;
  const failures = [];

  if (goldenReport.status !== 'PASS' || goldenReport.passed !== RULES_CATALOG.length) {
    failures.push(`Golden bundle failed: ${goldenReport.passed}/${RULES_CATALOG.length} passed`);
  }

  for (const m of mutations) {
    const cloned = structuredClone(golden);
    m.mutate(cloned);
    const res = auditCleanroomBankBundle(cloned, { strict: true });
    const targetFinding = res.findings.find((f) => f.ruleId === m.ruleId);
    if (targetFinding && targetFinding.status === 'FAIL') {
      adversarialCaught += 1;
    } else {
      failures.push(`Adversarial vector ${m.ruleId} (${m.label}) was not caught`);
    }
  }

  const sarif = goldenReport.toSarif210();
  const cbom = goldenReport.toCycloneDx16Cbom();
  const ok =
    failures.length === 0 &&
    goldenPassCount === 30 &&
    adversarialCaught === 30 &&
    sarif.version === '2.1.0' &&
    cbom.specVersion === '1.6';

  return {
    ok,
    packageName: '@syzygy-pqc/cleanroom-bank-verify',
    packageVersion: PACKAGE_VERSION,
    goldenPassCount,
    adversarialCaught,
    totalVectorsVerified: goldenPassCount + adversarialCaught,
    sarifRulesCount: sarif.runs[0].tool.driver.rules.length,
    cbomCryptoComponents: cbom.components.length,
    summary: `${goldenPassCount + adversarialCaught}/60 deterministic PASS/FAIL vectors verified`,
    failures,
  };
}
