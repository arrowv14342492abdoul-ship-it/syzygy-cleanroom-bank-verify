/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Two-Tier PQC Envelope Verifier, Dual-Hash (SHA-512||SHA3-512) Checker &
 * NSA CNSA 2.0 FAQ v2.2 vs. Orthogonal NIST FIPS 205 SLH-DSA-256s Classifier.
 */

import crypto from 'node:crypto';

export const CNSA_2_0_APPROVED_ALGORITHMS = new Set([
  'ML-KEM-1024',
  'ML-DSA-87',
  'AES-256',
  'AES-256-GCM',
  'SHA-384',
  'SHA-512',
  'LMS',
  'XMSS',
]);

export const ORTHOGONAL_FIPS_205_ARCHIVAL_ALGORITHMS = new Set([
  'SLH-DSA-SHAKE-256s',
  'SLH-DSA-SHA2-256s',
  'SLH-DSA-256s',
]);

export function computeDualHashHex(payloadText) {
  const sha512Hex = crypto.createHash('sha512').update(payloadText).digest('hex');
  const sha3_512Hex = crypto.createHash('sha3-512').update(payloadText).digest('hex');
  return {
    algorithm: 'SHA-512||SHA3-512',
    sha512Hex,
    sha3_512Hex,
    combinedHex: `${sha512Hex}:${sha3_512Hex}`,
  };
}

/**
 * Verifies Two-Tier PQC compliance on instant/wholesale banking rails:
 * - Inline signing: ML-DSA-87 (4,627 B, <15 ms instant-rail SLA)
 * - Archival Merkle root: SLH-DSA-SHAKE-256s (29,792 B, >=10 s batch window)
 * - Strictly rejects per-tx SLH-DSA and pure RLWE FHE on instant payment rails (Veto V4).
 */
export function verifyTwoTierPqcEnvelope(pqcSpec) {
  if (!pqcSpec || typeof pqcSpec !== 'object') {
    return { valid: false, reason: 'Missing custody.twoTierPqc specification' };
  }
  const inlineOk =
    pqcSpec.inlineAlgorithm === 'ML-DSA-87' &&
    Number(pqcSpec.inlineSignatureBytes) === 4627 &&
    Number(pqcSpec.inlineLatencyMs) > 0 &&
    Number(pqcSpec.inlineLatencyMs) < 15.0;

  const archivalOk =
    ORTHOGONAL_FIPS_205_ARCHIVAL_ALGORITHMS.has(String(pqcSpec.archivalAlgorithm)) &&
    Number(pqcSpec.archivalSignatureBytes) === 29792 &&
    Number(pqcSpec.archivalBatchWindowSec) >= 10;

  const kemOk =
    pqcSpec.kemAlgorithm === 'ML-KEM-1024' && Number(pqcSpec.kemCiphertextBytes) === 1568;

  const vetoFlagsOk =
    pqcSpec.perTxSlhDsaEnabled === false && pqcSpec.pureFheInstantRailEnabled === false;

  return {
    valid: inlineOk && archivalOk && kemOk && vetoFlagsOk,
    inlineOk,
    archivalOk,
    kemOk,
    vetoFlagsOk,
  };
}

/**
 * Enforces BV10: NSA CNSA 2.0 FAQ v2.2 (Oct 2026) includes ML-KEM-1024, ML-DSA-87, AES-256,
 * SHA-384/512, LMS/XMSS — NEVER NIST FIPS 205 SLH-DSA, which MUST be tagged as
 * `NIST_FIPS_205_ORTHOGONAL_ARCHIVAL` defense-in-depth!
 */
export function classifyCnsa20VsOrthogonal(algorithmsList) {
  if (!Array.isArray(algorithmsList) || algorithmsList.length === 0) {
    return { valid: false, misclassified: ['EMPTY_ALGORITHM_LIST'] };
  }
  const misclassified = [];
  let sawSlhDsa = false;
  let sawMlDsa87 = false;
  let sawMlKem1024 = false;

  for (const entry of algorithmsList) {
    const name = String(entry?.name || '');
    const cls = String(entry?.classification || '');
    if (name === 'ML-DSA-87') sawMlDsa87 = true;
    if (name === 'ML-KEM-1024') sawMlKem1024 = true;
    if (ORTHOGONAL_FIPS_205_ARCHIVAL_ALGORITHMS.has(name)) {
      sawSlhDsa = true;
      if (cls === 'NSA_CNSA_2_0' || cls === 'NSA_CNSA_2_0_APPROVED') {
        misclassified.push(`${name}: falsely classified inside NSA CNSA 2.0 (BV10 violation)`);
      } else if (
        cls !== 'NIST_FIPS_205_ORTHOGONAL_ARCHIVAL' &&
        cls !== 'NIST_FIPS_205_ORTHOGONAL_ARCHIVAL_NOT_CNSA_2_0'
      ) {
        misclassified.push(`${name}: missing explicit NIST_FIPS_205_ORTHOGONAL_ARCHIVAL tag`);
      }
    } else if (CNSA_2_0_APPROVED_ALGORITHMS.has(name)) {
      if (cls !== 'NSA_CNSA_2_0' && cls !== 'NSA_CNSA_2_0_APPROVED') {
        misclassified.push(`${name}: expected NSA_CNSA_2_0 classification`);
      }
    }
  }

  return {
    valid: misclassified.length === 0 && sawMlDsa87 && sawMlKem1024 && sawSlhDsa,
    misclassified,
  };
}
