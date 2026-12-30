/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pillar 4 Rules (`BNK-019`..`BNK-024`) — Studio #212 (`AEGIS-PROACTIVE-CUSTODY`).
 */

import { parseExactInt128 } from '../math/int128Ledger.mjs';
import {
  classifyCnsa20VsOrthogonal,
  verifyTwoTierPqcEnvelope,
} from '../crypto/twoTierPqcVerify.mjs';
import { verifyOsipIntentProof } from '../crypto/intentAndFirewall.mjs';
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

export function evaluatePillar4AegisCustody(bundle) {
  const custody = bundle?.custody ?? {};
  const results = [];

  // BNK-019: Out-of-Band Attested Signing Intent Proof (OSIP vs PLUMP SPIDER / Pix HSM hijacks)
  const osip = verifyOsipIntentProof(custody.osip);
  results.push(
    finding(
      'BNK-019',
      osip.valid,
      osip.valid
        ? 'Out-of-Band Attested Signing Intent Proof (OSIP) matched wire SHA-3-512 payload (defeats gateway HSM hijacks).'
        : `OSIP verification failed (${osip.reason ?? `intentHashMatches=${osip.intentHashMatches}, hwAttested=${osip.hardwareAttested}`}).`,
      osip,
    ),
  );

  // BNK-020: Two-Tier PQC Compliance (rejects per-tx SLH-DSA & pure-FHE on instant rails — Veto V4)
  const pqc = verifyTwoTierPqcEnvelope(custody.twoTierPqc);
  results.push(
    finding(
      'BNK-020',
      pqc.valid,
      pqc.valid
        ? 'Two-Tier PQC verified (ML-DSA-87 4,627 B inline <15 ms + 10s Merkle SLH-DSA-256s 29,792 B archival + ML-KEM-1024; 0 per-tx SLH-DSA/pure-FHE).'
        : `Two-Tier PQC policy failed (inlineOk=${pqc.inlineOk}, archivalOk=${pqc.archivalOk}, kemOk=${pqc.kemOk}, vetoFlagsOk=${pqc.vetoFlagsOk}).`,
      pqc,
    ),
  );

  // BNK-021: NSA CNSA 2.0 FAQ v2.2 vs orthogonal NIST FIPS 205 SLH-DSA classification (Veto BV10)
  const cnsa = classifyCnsa20VsOrthogonal(custody.algorithms);
  results.push(
    finding(
      'BNK-021',
      cnsa.valid,
      cnsa.valid
        ? 'Algorithm CBOM cleanly separates NSA CNSA 2.0 FAQ v2.2 (ML-KEM-1024/ML-DSA-87) from orthogonal NIST FIPS 205 SLH-DSA archival.'
        : `BV10 CBOM classification error: ${cnsa.misclassified.join('; ')}.`,
      cnsa,
    ),
  );

  // BNK-022: Aegis t-of-n 60s proactive share refresh, <18.4 us cryo-crowbar & BCH >=256 bits
  const aegis = custody.aegisHsm ?? {};
  let zeroSumOk = false;
  try {
    zeroSumOk = parseExactInt128(aegis.zeroSumDeltaMinor ?? '1', 'zeroSumDeltaMinor') === 0n;
  } catch {
    zeroSumOk = false;
  }
  const aegisPass =
    Number(aegis.thresholdT) >= 3 &&
    Number(aegis.totalSharesN) >= 5 &&
    Number(aegis.thresholdT) <= Number(aegis.totalSharesN) &&
    Number(aegis.proactiveRefreshSec) > 0 &&
    Number(aegis.proactiveRefreshSec) <= 60 &&
    zeroSumOk &&
    Number(aegis.cryoCrowbarUs) > 0 &&
    Number(aegis.cryoCrowbarUs) < 18.4 &&
    Number(aegis.cryoTripTempC) >= -55 &&
    Number(aegis.cryoTripTempC) <= -40 &&
    Number(aegis.bchMinEntropyBits) >= 256;
  results.push(
    finding(
      'BNK-022',
      aegisPass,
      aegisPass
        ? `Aegis ${aegis.thresholdT}-of-${aegis.totalSharesN} HSM verified (${aegis.proactiveRefreshSec}s zero-sum refresh, ${aegis.cryoCrowbarUs} us < 18.4 us @ ${aegis.cryoTripTempC} C, ${aegis.bchMinEntropyBits} bits >= 256).`
        : `Aegis HSM invariant failed (t=${aegis.thresholdT}, n=${aegis.totalSharesN}, refreshSec=${aegis.proactiveRefreshSec}, crowbarUs=${aegis.cryoCrowbarUs}, cryoTripTempC=${aegis.cryoTripTempC}, entropyBits=${aegis.bchMinEntropyBits}).`,
      aegis,
    ),
  );

  // BNK-023: MTC-CA independent Merkle Tree Certs trust root (zero compromised legacy CA dependency)
  const pki = custody.pki ?? {};
  const pkiPass =
    pki.scheme === 'MTC_CA_MERKLE_TREE_CERTS_09' &&
    pki.legacyCompromisedCaFallback === false &&
    Number(pki.proofBytes) > 0 &&
    Number(pki.proofBytes) <= 2048;
  results.push(
    finding(
      'BNK-023',
      pkiPass,
      pkiPass
        ? `MTC-CA (draft-ietf-plants-merkle-tree-certs-09) verified (${pki.proofBytes} B proof, zero compromised legacy CA fallback).`
        : `PKI independence failed (scheme=${String(pki.scheme)}, legacyFallback=${Boolean(pki.legacyCompromisedCaFallback)}, proofBytes=${pki.proofBytes}).`,
      pki,
    ),
  );

  // BNK-024: OASIS PKCS #11 v3.2 non-extractable hardware key lock & volatile PUF root only
  const pkcs = custody.pkcs11 ?? {};
  const pkcsPass =
    pkcs.ckaExtractable === false &&
    pkcs.ckaSensitive === true &&
    pkcs.volatilePufRootOnly === true;
  results.push(
    finding(
      'BNK-024',
      pkcsPass,
      pkcsPass
        ? 'OASIS PKCS #11 v3.2 lock verified (CKA_EXTRACTABLE=false, CKA_SENSITIVE=true, strictly volatile S_PUF root).'
        : `PKCS #11 v3.2 hardware key safety failed (extractable=${Boolean(pkcs.ckaExtractable)}, sensitive=${Boolean(pkcs.ckaSensitive)}, volatileRoot=${Boolean(pkcs.volatilePufRootOnly)}).`,
      pkcs,
    ),
  );

  return { findings: results };
}
