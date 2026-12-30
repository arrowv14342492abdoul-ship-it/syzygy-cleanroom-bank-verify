/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Real Post-Quantum Two-Tier Envelope Verifier (@noble/post-quantum FIPS 204 ML-DSA-87 +
 * FIPS 205 SLH-DSA-SHAKE-256s / SLH-DSA-SHA2-256s), Dual-Hash (SHA-512||SHA3-512) Checker,
 * and NSA CNSA 2.0 FAQ v2.2 vs. Orthogonal NIST FIPS 205 Archival Classifier.
 */

import crypto from 'node:crypto';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_256s, slh_dsa_shake_256s } from '@noble/post-quantum/slh-dsa.js';

export const ML_DSA_87_PUBLIC_KEY_BYTES = 2592;
export const ML_DSA_87_SIGNATURE_BYTES = 4627;
export const SLH_DSA_256S_PUBLIC_KEY_BYTES = 64;
export const SLH_DSA_256S_SIGNATURE_BYTES = 29792;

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

function decodeBase64Url(input) {
  if (typeof input !== 'string' || input.trim().length === 0) return null;
  try {
    return new Uint8Array(Buffer.from(input.trim(), 'base64url'));
  } catch {
    return null;
  }
}

export function signMlDsa87Detached(messageUtf8, seed32) {
  const seed = seed32 ? new Uint8Array(seed32) : new Uint8Array(crypto.randomBytes(32));
  const { publicKey, secretKey } = ml_dsa87.keygen(seed);
  const msgBytes = new Uint8Array(Buffer.from(String(messageUtf8), 'utf8'));
  const sig = ml_dsa87.sign(msgBytes, secretKey);
  return {
    algorithm: 'ML-DSA-87',
    publicKeyB64Url: Buffer.from(publicKey).toString('base64url'),
    signatureB64Url: Buffer.from(sig).toString('base64url'),
    publicKeyBytes: publicKey.length,
    signatureBytes: sig.length,
  };
}

export function verifyMlDsa87Detached(messageUtf8, signatureB64Url, publicKeyB64Url) {
  const sigBytes = decodeBase64Url(signatureB64Url);
  const pubBytes = decodeBase64Url(publicKeyB64Url);
  if (
    !sigBytes ||
    !pubBytes ||
    sigBytes.length !== ML_DSA_87_SIGNATURE_BYTES ||
    pubBytes.length !== ML_DSA_87_PUBLIC_KEY_BYTES
  ) {
    return {
      valid: false,
      reason: 'ML_DSA_87_MISSING_OR_INVALID_LENGTH',
      signatureBytes: sigBytes?.length ?? 0,
      publicKeyBytes: pubBytes?.length ?? 0,
    };
  }
  try {
    const msgBytes = new Uint8Array(Buffer.from(String(messageUtf8), 'utf8'));
    const ok = ml_dsa87.verify(sigBytes, msgBytes, pubBytes);
    return {
      valid: ok,
      reason: ok ? 'VERIFIED_FIPS_204_ML_DSA_87' : 'ML_DSA_87_SIGNATURE_INVALID',
      signatureBytes: sigBytes.length,
      publicKeyBytes: pubBytes.length,
    };
  } catch (err) {
    return {
      valid: false,
      reason: `ML_DSA_87_VERIFY_ERROR:${err instanceof Error ? err.message : String(err)}`,
      signatureBytes: sigBytes.length,
      publicKeyBytes: pubBytes.length,
    };
  }
}

export function verifySlhDsa256sDetached(
  messageUtf8,
  signatureB64Url,
  publicKeyB64Url,
  variant = 'SLH-DSA-SHAKE-256s',
) {
  const sigBytes = decodeBase64Url(signatureB64Url);
  const pubBytes = decodeBase64Url(publicKeyB64Url);
  if (
    !sigBytes ||
    !pubBytes ||
    sigBytes.length !== SLH_DSA_256S_SIGNATURE_BYTES ||
    pubBytes.length !== SLH_DSA_256S_PUBLIC_KEY_BYTES
  ) {
    return {
      valid: false,
      reason: 'SLH_DSA_256S_MISSING_OR_INVALID_LENGTH',
      signatureBytes: sigBytes?.length ?? 0,
      publicKeyBytes: pubBytes?.length ?? 0,
    };
  }
  try {
    const msgBytes = new Uint8Array(Buffer.from(String(messageUtf8), 'utf8'));
    const verifier = variant === 'SLH-DSA-SHA2-256s' ? slh_dsa_sha2_256s : slh_dsa_shake_256s;
    const ok = verifier.verify(sigBytes, msgBytes, pubBytes);
    return {
      valid: ok,
      reason: ok ? 'VERIFIED_FIPS_205_SLH_DSA_256S' : 'SLH_DSA_256S_SIGNATURE_INVALID',
      signatureBytes: sigBytes.length,
      publicKeyBytes: pubBytes.length,
    };
  } catch (err) {
    return {
      valid: false,
      reason: `SLH_DSA_256S_VERIFY_ERROR:${err instanceof Error ? err.message : String(err)}`,
      signatureBytes: sigBytes.length,
      publicKeyBytes: pubBytes.length,
    };
  }
}

/**
 * Verifies Two-Tier PQC compliance on instant/wholesale banking rails using REAL
 * `@noble/post-quantum` FIPS 204 `ml_dsa87.verify()` AND FIPS 205 `slh_dsa_shake_256s.verify()`:
 * - Inline signing: ML-DSA-87 (4,627 B real cryptographic verify, <15 ms instant-rail SLA)
 * - Archival Merkle root: SLH-DSA-SHAKE-256s / SHA2-256s (29,792 B real verify, >=10 s batch window)
 * - Strictly rejects unsigned metadata-only envelopes, per-tx SLH-DSA, and pure RLWE FHE (Veto V4).
 */
export function verifyTwoTierPqcEnvelope(pqcSpec) {
  if (!pqcSpec || typeof pqcSpec !== 'object') {
    return { valid: false, reason: 'Missing custody.twoTierPqc specification' };
  }

  const inlineTranscript = String(pqcSpec.inlineTranscript || '');
  const mlDsaCheck =
    inlineTranscript.length > 0
      ? verifyMlDsa87Detached(
          inlineTranscript,
          pqcSpec.inlineSignatureB64Url,
          pqcSpec.inlinePublicKeyB64Url,
        )
      : { valid: false, reason: 'MISSING_INLINE_TRANSCRIPT', signatureBytes: 0, publicKeyBytes: 0 };

  const inlineOk =
    pqcSpec.inlineAlgorithm === 'ML-DSA-87' &&
    Number(pqcSpec.inlineSignatureBytes) === ML_DSA_87_SIGNATURE_BYTES &&
    mlDsaCheck.valid === true &&
    Number(pqcSpec.inlineLatencyMs) > 0 &&
    Number(pqcSpec.inlineLatencyMs) < 15.0;

  const archivalTranscript = String(
    pqcSpec.archivalTranscript ||
      (pqcSpec.archivalMerkleRootHex
        ? `SYZYGY-BANK-ARCHIVAL-SLH-DSA-256S:${pqcSpec.archivalMerkleRootHex}`
        : ''),
  );
  const slhCheck =
    archivalTranscript.length > 0
      ? verifySlhDsa256sDetached(
          archivalTranscript,
          pqcSpec.archivalSignatureB64Url,
          pqcSpec.archivalPublicKeyB64Url,
          String(pqcSpec.archivalAlgorithm || 'SLH-DSA-SHAKE-256s'),
        )
      : { valid: false, reason: 'MISSING_ARCHIVAL_TRANSCRIPT', signatureBytes: 0, publicKeyBytes: 0 };

  const archivalOk =
    ORTHOGONAL_FIPS_205_ARCHIVAL_ALGORITHMS.has(String(pqcSpec.archivalAlgorithm)) &&
    Number(pqcSpec.archivalSignatureBytes) === SLH_DSA_256S_SIGNATURE_BYTES &&
    slhCheck.valid === true &&
    Number(pqcSpec.archivalBatchWindowSec) >= 10;

  const kemOk =
    pqcSpec.kemAlgorithm === 'ML-KEM-1024' && Number(pqcSpec.kemCiphertextBytes) === 1568;

  const vetoFlagsOk =
    pqcSpec.perTxSlhDsaEnabled === false && pqcSpec.pureFheInstantRailEnabled === false;

  return {
    valid: inlineOk && archivalOk && kemOk && vetoFlagsOk,
    inlineOk,
    inlineCryptoReason: mlDsaCheck.reason,
    archivalOk,
    archivalCryptoReason: slhCheck.reason,
    kemOk,
    vetoFlagsOk,
  };
}

/**
 * Enforces BV10: NSA CNSA 2.0 FAQ v2.2 includes ML-KEM-1024, ML-DSA-87, AES-256,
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
