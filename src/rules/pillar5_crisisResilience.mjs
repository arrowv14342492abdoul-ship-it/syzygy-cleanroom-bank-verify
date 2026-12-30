/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pillar 5 Rules (`BNK-025`..`BNK-030`) — Studio #213 (`CRISIS-CONTINUITY-OFFLINE`).
 */

import { parseExactInt128 } from '../math/int128Ledger.mjs';
import { verifyBaselLcrNsfr } from '../math/baselLcrNsfr.mjs';
import { auditStandaloneDualEntityGovernance } from '../crypto/intentAndFirewall.mjs';
import { RULES_BY_ID } from './catalog.mjs';

const REQUIRED_RESILIENCE_FRAMEWORKS = [
  'EU_DORA',
  'UK_PS21_3_CTP',
  'CH_FINMA_2023_1',
  'AU_APRA_CPS_230',
  'SG_MAS_TRM',
  'HK_OR_2',
  'CA_OSFI_E21',
];

const JURISDICTION_FRAMEWORK_MAP = Object.freeze({
  global: REQUIRED_RESILIENCE_FRAMEWORKS,
  eu: ['EU_DORA'],
  us: ['EU_DORA'],
  uk: ['UK_PS21_3_CTP'],
  ch: ['CH_FINMA_2023_1'],
  ca: ['CA_OSFI_E21'],
  apac: ['AU_APRA_CPS_230', 'SG_MAS_TRM', 'HK_OR_2'],
  latam: ['EU_DORA'],
  mena: ['EU_DORA'],
  africa: ['EU_DORA'],
});

const PENDING_NON_ENACTED_INSTRUMENTS = [
  'COM(2023) 369',
  '91 FR 30627',
  '89 FR 80135',
  'PSD3/PSR',
];

function finding(ruleId, pass, message, evidence) {
  const meta = RULES_BY_ID[ruleId];
  return {
    ruleId,
    pillar: meta.pillar,
    studio: meta.studio,
    severity: meta.severity,
    status: pass ? 'PASS' : 'FAIL',
    message,
    citation: meta.citation,
    evidence,
  };
}

export function evaluatePillar5CrisisResilience(bundle, options = {}) {
  const crisis = bundle?.crisis ?? {};
  const jurisdiction = String(options.jurisdiction || 'global').toLowerCase();
  const requiredForJurisdiction =
    JURISDICTION_FRAMEWORK_MAP[jurisdiction] || REQUIRED_RESILIENCE_FRAMEWORKS;
  const results = [];

  // BNK-025: FS-ISAC Resilience Congress (Sheltered Harbor specification) <24h golden recovery & WORM
  const vault = crisis.goldenVault ?? {};
  let wormDrift = 'INVALID';
  let vaultPass = false;
  try {
    const d = parseExactInt128(vault.wormDriftMinor, 'wormDriftMinor');
    wormDrift = d.toString();
    vaultPass =
      vault.stewardship === 'FS_ISAC_RESILIENCE_CONGRESS' &&
      String(vault.specificationLabel || '').includes('FS-ISAC Resilience Congress (Sheltered Harbor specification)') &&
      Number(vault.goldenRecoveryRtoHours) > 0 &&
      Number(vault.goldenRecoveryRtoHours) < 24 &&
      vault.wormDualHashVerified === true &&
      d === 0n;
  } catch {
    vaultPass = false;
  }
  results.push(
    finding(
      'BNK-025',
      vaultPass,
      vaultPass
        ? `FS-ISAC Resilience Congress (Sheltered Harbor specification) verified (RTO ${vault.goldenRecoveryRtoHours} h < 24 h, WORM dual-hash valid, 0-cent drift).`
        : `Golden vault recovery check failed (stewardship=${String(vault.stewardship)}, rtoHours=${vault.goldenRecoveryRtoHours}, wormDrift=${wormDrift}).`,
      { ...vault, wormDriftMinor: wormDrift },
    ),
  );

  // BNK-026: Basel III LCR >= 100% & NSFR >= 100% (rejects DLT Basel exemption myths BV3)
  const liq = verifyBaselLcrNsfr(crisis.liquidity);
  results.push(
    finding(
      'BNK-026',
      liq.valid,
      liq.valid
        ? `Basel III liquidity verified (post-shock LCR ${liq.lcrPostShockPct}% >= 100%, NSFR ${liq.nsfrPct}% >= 100%, 0 DLT exemption myths).`
        : `Basel III liquidity / BV3 violation (LCR=${liq.lcrPostShockPct}%, NSFR=${liq.nsfrPct}%, dltExempts=${liq.dltExemptsBaselClaim}).`,
      liq,
    ),
  );

  // BNK-027: Hardware-bounded offline crisis caps & enacted-vs-proposed law separation
  const offline = crisis.offlineContinuity ?? {};
  const statMap = offline.statutoryStatusMap ?? {};
  let capOk = false;
  try {
    const cap = parseExactInt128(offline.hardwareEnforcedCapMinor, 'hardwareEnforcedCapMinor');
    capOk = cap > 0n && cap <= 50000n && Number(offline.maxConsecutiveOfflineTaps) >= 1 && Number(offline.maxConsecutiveOfflineTaps) <= 10;
  } catch {
    capOk = false;
  }
  const misclassifiedLaws = [];
  for (const inst of PENDING_NON_ENACTED_INSTRUMENTS) {
    const status = String(statMap[inst] || '');
    if (status !== 'PROPOSED_OR_PENDING_EIF') {
      misclassifiedLaws.push(`${inst}=${status || 'MISSING'}`);
    }
  }
  const offlinePass = capOk && misclassifiedLaws.length === 0;
  results.push(
    finding(
      'BNK-027',
      offlinePass,
      offlinePass
        ? `Hardware-bounded offline crisis caps (${offline.hardwareEnforcedCapMinor} minor <= 50000, <=10 taps) & enacted-vs-proposed law lock verified.`
        : `Offline cap or enacted-vs-proposed law check failed (capOk=${capOk}, misclassified=${misclassifiedLaws.join(', ')}).`,
      { capOk, misclassifiedLaws },
    ),
  );

  // BNK-028: Operational resilience mapping scoped by --jurisdiction & stressed CTPP exit
  const resMap = crisis.resilienceMapping ?? {};
  const covered = new Set(Array.isArray(resMap.frameworksCovered) ? resMap.frameworksCovered : []);
  const missingFrameworks = requiredForJurisdiction.filter((f) => !covered.has(f));
  const resPass = missingFrameworks.length === 0 && resMap.stressedCtppExitTested === true;
  results.push(
    finding(
      'BNK-028',
      resPass,
      resPass
        ? `Operational resilience frameworks verified for jurisdiction="${jurisdiction}" (${requiredForJurisdiction.join(', ')}) & stressed CTPP exit tested.`
        : `Resilience mapping incomplete for jurisdiction="${jurisdiction}" (missing=${missingFrameworks.join(', ')}, stressedCtppExitTested=${Boolean(resMap.stressedCtppExitTested)}).`,
      { jurisdiction, requiredFrameworks: requiredForJurisdiction, missingFrameworks, stressedCtppExitTested: Boolean(resMap.stressedCtppExitTested) },
    ),
  );

  // BNK-029: GDPR Art. 22 & EU AI Act human-in-the-loop gate (Veto BV11)
  const hitl = crisis.hitlGate ?? {};
  const hitlPass =
    hitl.autonomousAccountTermination === false && hitl.humanReviewQueueEnforced === true;
  results.push(
    finding(
      'BNK-029',
      hitlPass,
      hitlPass
        ? 'GDPR Art. 22 & EU AI Act human-in-the-loop gate verified (zero autonomous account termination).'
        : `BV11 HITL violation (autonomousTermination=${Boolean(hitl.autonomousAccountTermination)}, humanReviewEnforced=${Boolean(hitl.humanReviewQueueEnforced)}).`,
      hitl,
    ),
  );

  // BNK-030: Standalone dual-entity zero-FOCI & zero-contamination governance (Veto BV12)
  const gov = auditStandaloneDualEntityGovernance(crisis.governance);
  results.push(
    finding(
      'BNK-030',
      gov.valid,
      gov.valid
        ? 'Standalone dual-entity Zero-FOCI governance verified (Syzygy Holdings B.V. EU ITAR-Free vs. independent Syzygy Defense, Inc. US).'
        : `BV12 dual-entity governance violation: ${gov.violations.join('; ')}.`,
      gov,
    ),
  );

  return {
    findings: results,
    lcrPostShockPct: liq.lcrPostShockPct,
    nsfrPct: liq.nsfrPct,
  };
}
