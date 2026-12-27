/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pillar 2 Rules (`BNK-007`..`BNK-012`) — Studio #210 (`ASSUME-BREACH-CUTOVER`).
 */

import { parseExactInt128 } from '../math/int128Ledger.mjs';
import { auditTriShieldAirGap } from '../crypto/intentAndFirewall.mjs';
import { RULES_BY_ID } from './catalog.mjs';

const HEX64_RE = /^[0-9a-f]{64,128}$/i;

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

export function evaluatePillar2Cutover(bundle) {
  const cutover = bundle?.cutover ?? {};
  const results = [];

  // BNK-007: Hardware EAL7+ one-way optical data diode enforcement (Veto TV2)
  const diode = cutover.opticalDiode ?? {};
  const diodePass =
    Number(diode.ealLevel) >= 7 &&
    diode.unidirectional === true &&
    diode.reverseChannelBlocked === true;
  results.push(
    finding(
      'BNK-007',
      diodePass,
      diodePass
        ? `Hardware EAL${diode.ealLevel}+ one-way optical data diode verified (zero reverse path to compromised legacy core).`
        : `Veto TV2 violated: optical diode must be EAL>=7 unidirectional with reverseChannelBlocked=true.`,
      diode,
    ),
  );

  // BNK-008: 3-Way External Truth Reconciliation (0-cent residual)
  const recon = cutover.threeWayReconciliation ?? {};
  let reconResidual = 'INVALID';
  let reconPass = false;
  try {
    const res = parseExactInt128(recon.residualMinor, 'threeWayReconciliation.residualMinor');
    reconResidual = res.toString();
    reconPass =
      HEX64_RE.test(String(recon.fsIsacWormSnapshotHash || '')) &&
      HEX64_RE.test(String(recon.centralBankCamt053Hash || '')) &&
      HEX64_RE.test(String(recon.externalCsdCardMomoHash || '')) &&
      res === 0n;
  } catch {
    reconPass = false;
  }
  results.push(
    finding(
      'BNK-008',
      reconPass,
      reconPass
        ? '3-Way External Truth Reconciliation verified across FS-ISAC Resilience Congress WORM, CB camt.053 & CSD/Card/MoMo (0-cent residual).'
        : `3-Way External Truth Reconciliation failed (residual=${reconResidual}; all 3 external truth digests required per TV1).`,
      { ...recon, residualMinor: reconResidual },
    ),
  );

  // BNK-009: GREEN/AMBER/RED partition integrity & zero unlawful insured-deposit haircuts (BV2 / TV4)
  const triage = cutover.triage ?? {};
  const triagePass =
    Number(triage.falseGreenPromotions) === 0 &&
    Number(triage.unlawfulInsuredDepositHaircuts) === 0 &&
    triage.amberVerifiedFloorReleased === true &&
    Number(triage.greenAccounts) >= 0 &&
    Number(triage.redQuarantinedAccounts) >= 0;
  results.push(
    finding(
      'BNK-009',
      triagePass,
      triagePass
        ? `GREEN/AMBER/RED triage verified (0 false Green promotions, 0 unlawful insured-deposit haircuts, AMBER verified floor live).`
        : `Triage / deposit protection violation (falseGreen=${triage.falseGreenPromotions}, unlawfulHaircuts=${triage.unlawfulInsuredDepositHaircuts}, amberFloor=${Boolean(triage.amberVerifiedFloorReleased)}).`,
      triage,
    ),
  );

  // BNK-010: UETR-keyed progressive cohort cutover [1,10,50,100] & <=30s rollback (TV6)
  const cohorts = cutover.cohorts ?? {};
  const sched = Array.isArray(cohorts.progressiveSchedule) ? cohorts.progressiveSchedule : [];
  const schedMatch =
    sched.length === 4 &&
    sched[0] === 1 &&
    sched[1] === 10 &&
    sched[2] === 50 &&
    sched[3] === 100;
  const cohortPass =
    schedMatch &&
    cohorts.uetrIdempotencyEnforced === true &&
    Number(cohorts.duplicateDebits) === 0 &&
    Number(cohorts.rollbackSec) > 0 &&
    Number(cohorts.rollbackSec) <= 30;
  results.push(
    finding(
      'BNK-010',
      cohortPass,
      cohortPass
        ? `Progressive UETR cohort switchover [1%->10%->50%->100%] verified (0 duplicate debits, ${cohorts.rollbackSec} s <= 30 s rollback).`
        : `Cohort switchover policy violated (schedule=${JSON.stringify(sched)}, duplicateDebits=${cohorts.duplicateDebits}, rollbackSec=${cohorts.rollbackSec}).`,
      cohorts,
    ),
  );

  // BNK-011: Adversarial Shadow-Run Divergence Trap (SHADOW-TRAP)
  const shadow = cutover.shadowTrap ?? {};
  let shadowDiv = 'INVALID';
  let shadowPass = false;
  try {
    const div = parseExactInt128(shadow.unreconciledDivergenceMinor, 'unreconciledDivergenceMinor');
    shadowDiv = div.toString();
    shadowPass = div === 0n && shadow.cohortAdvanceBlockedOnDivergence === true;
  } catch {
    shadowPass = false;
  }
  results.push(
    finding(
      'BNK-011',
      shadowPass,
      shadowPass
        ? 'SHADOW-TRAP verified: 0 unreconciled shadow-run divergence minor units prior to cohort promotion.'
        : `SHADOW-TRAP failed (unreconciledDivergenceMinor=${shadowDiv}, blockedOnDivergence=${Boolean(shadow.cohortAdvanceBlockedOnDivergence)}).`,
      { ...shadow, unreconciledDivergenceMinor: shadowDiv },
    ),
  );

  // BNK-012: Hard 3-way statutory air-gap (Div #21 <-> Div #19 §5318(g)(2) <-> Div #20 §6103/MAAC/DAC)
  const airGap = auditTriShieldAirGap(bundle);
  results.push(
    finding(
      'BNK-012',
      airGap.valid,
      airGap.valid
        ? '3-Way Statutory Air-Gap verified (0 §5318(g)(2) SAR leaks, 0 §6103/MAAC/DAC tax-return leaks, HTTP 403 enforced).'
        : `3-Way Statutory Air-Gap breach (leakedSar=${airGap.leakedSarKeys.length}, leakedTax=${airGap.leakedTaxKeys.length}, gatewayConfigOk=${airGap.gatewayConfigOk}).`,
      airGap,
    ),
  );

  return { findings: results };
}
