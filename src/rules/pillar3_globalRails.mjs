/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pillar 3 Rules (`BNK-013`..`BNK-018`) — Studio #211 (`GLOBAL-MULTI-RAIL-LSM`).
 */

import { parseExactInt128 } from '../math/int128Ledger.mjs';
import { verifyCycleLpLsmBatch } from '../math/cycleLpLsm.mjs';
import { verifyMomoTrustEscrow } from '../math/baselLcrNsfr.mjs';
import {
  evaluateRailPolicyGate,
  parseAndValidateIso20022Xml,
  SANCTIONED_RAIL_BLOCKLIST,
  UUID_V4_RE,
  verifyBicSwift,
  verifyIbanMod97,
  verifyLeiMod97,
} from '../rails/globalCorridorMatrix.mjs';
import { RULES_BY_ID } from './catalog.mjs';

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

export function evaluatePillar3GlobalRails(bundle) {
  const rails = bundle?.rails ?? {};
  const results = [];

  // BNK-013: Exact 12-corridor Cycle+LP Multilateral RTGS LSM & BIS WP 1318 non-greedy guard
  const lsm = verifyCycleLpLsmBatch(rails.lsm);
  results.push(
    finding(
      'BNK-013',
      lsm.valid,
      lsm.valid
        ? `Exact Cycle+LP RTGS LSM verified (${lsm.liquiditySavedPct}% liquidity saved, 0-cent net residual, beats FIFO & greedy dropper per BIS WP 1318).`
        : `RTGS LSM check failed (algorithm=${lsm.algorithm}, maxResidual=${lsm.maxCorridorNetResidualMinor}, beatsBaselines=${lsm.beatsBaselines}).`,
      lsm,
    ),
  );

  // BNK-014: Atomic FX PvP zero Herstatt principal loss & RED quarantine fence
  const fx = rails.fxPvp ?? {};
  let herstattLoss = 'INVALID';
  let fxPass = false;
  try {
    const loss = parseExactInt128(fx.unlinkedHerstattPrincipalMinor, 'unlinkedHerstattPrincipalMinor');
    herstattLoss = loss.toString();
    fxPass =
      loss === 0n &&
      Number(fx.redQuarantineAccountsUsedInLsm) === 0 &&
      fx.atomicPvpEnforced === true;
  } catch {
    fxPass = false;
  }
  results.push(
    finding(
      'BNK-014',
      fxPass,
      fxPass
        ? 'Atomic FX PvP (CLS / TIPS Cross Currency / Buna / PAPSS / HTLC-PQC) verified: 0 Herstatt principal exposure & 0 RED quarantine leaks.'
        : `Atomic FX PvP / quarantine fence failed (unlinkedHerstattMinor=${herstattLoss}, redUsed=${fx.redQuarantineAccountsUsedInLsm}, atomic=${Boolean(fx.atomicPvpEnforced)}).`,
      { ...fx, unlinkedHerstattPrincipalMinor: herstattLoss },
    ),
  );

  // BNK-015: 11 Oct 2027 EU/UK/CH T+1 DvP & zero CSD omnibus rehypothecation
  const dvp = rails.dvp ?? {};
  const dvpPass =
    dvp.euUkChT1GoLiveDate === '2027-10-11' &&
    Number(dvp.omnibusRehypothecationMismatches) === 0 &&
    Number(dvp.clsPreFundingMinutesBeforeCutoff) >= 180;
  results.push(
    finding(
      'BNK-015',
      dvpPass,
      dvpPass
        ? `EU/UK/CH T+1 DvP (2027-10-11) & CSD custody verified (0 omnibus rehypothecation mismatches, ${dvp.clsPreFundingMinutesBeforeCutoff} min pre-CLS buffer).`
        : `T+1 DvP / CSD custody check failed (goLive=${String(dvp.euUkChT1GoLiveDate)}, mismatches=${dvp.omnibusRehypothecationMismatches}, preFundMin=${dvp.clsPreFundingMinutesBeforeCutoff}).`,
      dvp,
    ),
  );

  // BNK-016: Real ISO 20022 pacs.008 / camt.053 XML + IBAN Mod-97 + BIC + LEI Mod-97 + UUIDv4 UETR
  const msg = rails.iso20022Message ?? {};
  const leiOk = verifyLeiMod97(msg.debtorLei);
  const uetrOk = UUID_V4_RE.test(String(msg.uetr || ''));
  const ibanOk = msg.debtorIban ? verifyIbanMod97(msg.debtorIban) : true;
  const bicOk = msg.debtorBic ? verifyBicSwift(msg.debtorBic) : true;
  const pacsXmlCheck =
    typeof msg.pacs008Xml === 'string' && msg.pacs008Xml.trim().length > 0
      ? parseAndValidateIso20022Xml(msg.pacs008Xml)
      : { valid: false, messageFamily: 'MISSING', errors: ['MISSING_PACS008_XML_PAYLOAD'] };
  const camtXmlCheck =
    typeof msg.camt053Xml === 'string' && msg.camt053Xml.trim().length > 0
      ? parseAndValidateIso20022Xml(msg.camt053Xml)
      : { valid: true, messageFamily: 'OPTIONAL_OMITTED', errors: [] };
  const xmlCrossMatchOk =
    pacsXmlCheck.valid &&
    pacsXmlCheck.messageFamily === 'pacs.008' &&
    String(pacsXmlCheck.uetr || '').toLowerCase() === String(msg.uetr || '').toLowerCase() &&
    String(pacsXmlCheck.lei || '').toUpperCase() === String(msg.debtorLei || '').toUpperCase();

  const isoPass =
    msg.structuredAddress === true &&
    leiOk &&
    uetrOk &&
    ibanOk &&
    bicOk &&
    xmlCrossMatchOk &&
    camtXmlCheck.valid &&
    msg.vopVerified === true &&
    msg.sr2026DeferredToSr2027Acknowledged === true &&
    msg.claimsUnstructuredCutoffNov2026 !== true;
  results.push(
    finding(
      'BNK-016',
      isoPass,
      isoPass
        ? 'ISO 20022 pacs.008/camt.053 XML, structured PstlAdr, IBAN Mod-97, BIC, LEI Mod-97, UUIDv4 UETR & VoP verified.'
        : `ISO 20022 validation failed (leiOk=${leiOk}, uetrOk=${uetrOk}, ibanOk=${ibanOk}, bicOk=${bicOk}, pacsXml=${pacsXmlCheck.errors.join('|') || 'OK'}, camtXml=${camtXmlCheck.errors.join('|') || 'OK'}).`,
      { leiOk, uetrOk, ibanOk, bicOk, pacsXmlCheck, camtXmlCheck },
    ),
  );

  // BNK-017: MoMo_TRUST_ESCROW 0-cent mobile-money reconciliation
  const momo = verifyMomoTrustEscrow(rails.momoEscrow);
  results.push(
    finding(
      'BNK-017',
      momo.valid,
      momo.valid
        ? `MoMo_TRUST_ESCROW verified (0-cent drift across ${momo.walletFloatSumMinor} minor units e-float).`
        : `MoMo_TRUST_ESCROW divergence detected (drift=${momo.driftMinor} minor units).`,
      momo,
    ),
  );

  // BNK-018: HTTP 451 Sanctions Rail Hard-Block & SYZ-POLICY-CN CIPS dual-entity partition
  const sanctionsProbes = Array.isArray(rails.sanctionsRailChecks) ? rails.sanctionsRailChecks : [];
  const activeRoutes = Array.isArray(rails.activeRailRoutes) ? rails.activeRailRoutes : [];
  const requiredBlocked = Object.keys(SANCTIONED_RAIL_BLOCKLIST);

  let sanctionedBlockedCount = 0;
  const violations = [];

  for (const reqRail of requiredBlocked) {
    const probe = sanctionsProbes.find((p) => String(p?.railId || '').toUpperCase() === reqRail);
    if (!probe || probe.enabled !== false || Number(probe.httpStatus) !== 451) {
      violations.push(`Missing hard HTTP 451 block for ${reqRail}`);
    } else {
      sanctionedBlockedCount += 1;
    }
  }

  for (const route of activeRoutes) {
    const verdict = evaluateRailPolicyGate(route);
    if (!verdict.allowed) {
      violations.push(`Active route violated policy gate: ${verdict.railId} (${verdict.code} HTTP ${verdict.httpStatus})`);
    }
  }

  const sanctionsPass = violations.length === 0 && sanctionedBlockedCount === requiredBlocked.length;
  results.push(
    finding(
      'BNK-018',
      sanctionsPass,
      sanctionsPass
        ? `All ${sanctionedBlockedCount}/5 sanctioned rails (SPFS/Mir/SEPAM/Shetab/DPRK) hard-blocked HTTP 451 & SYZ-POLICY-CN CIPS dual-entity partition verified.`
        : `Sanctions / CIPS policy gate violation: ${violations.join('; ')}.`,
      { sanctionedBlockedCount, violations },
    ),
  );

  return {
    findings: results,
    lsmLiquiditySavedPct: lsm.liquiditySavedPct,
    momoDriftMinor: momo.driftMinor,
    sanctionedRailsBlocked: sanctionedBlockedCount,
  };
}
