/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pillar 1 Rules (`BNK-001`..`BNK-006`) — Studio #209 (`CLEAN-CORE-128`).
 */

import {
  parseExactInt128,
  verifyDoubleEntryInt128,
  verifyMerkleSumProof,
} from '../math/int128Ledger.mjs';
import { RULES_BY_ID } from './catalog.mjs';

const GOLDILOCKS_PRIME = '18446744069414584321';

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

export function evaluatePillar1CleanCore(bundle) {
  const core = bundle?.core ?? {};
  const results = [];

  // BNK-001: Exact int128 double-entry conservation
  const de = verifyDoubleEntryInt128(core);
  results.push(
    finding(
      'BNK-001',
      de.valid,
      de.valid
        ? `Exact int128 double-entry balance conserved (residual=${de.residualMinor} minor units).`
        : `Double-entry conservation failed (residual=${de.residualMinor}${de.error ? `; ${de.error}` : ''}).`,
      de,
    ),
  );

  // BNK-002: SHA-3-512 Merkle Sum Tree solvency proof
  const mst = verifyMerkleSumProof(core.merkleSumTree);
  results.push(
    finding(
      'BNK-002',
      mst.valid,
      mst.valid
        ? `SHA-3-512 Merkle Sum Tree inclusion & 0-cent sum conservation verified (${mst.computedRootSumMinor} minor units).`
        : `Merkle Sum Tree verification failed (${mst.reason ?? `rootMatches=${mst.rootMatches}, drift=${mst.sumDriftMinor}`}).`,
      mst,
    ),
  );

  // BNK-003: HotStuff-2 BFT-in-TEE Quorum (rejects CFT Raft under Assume-Breach Veto V1)
  const cons = core.consensus ?? {};
  const f = Number(cons.byzantineFaultsTolerated);
  const n = Number(cons.totalValidators);
  const q = Number(cons.quorumAttestedSigs);
  const bftPass =
    cons.protocol === 'HOTSTUFF2_BFT_TEE' &&
    Number.isInteger(f) &&
    f >= 1 &&
    Number.isInteger(n) &&
    n >= 3 * f + 1 &&
    Number.isInteger(q) &&
    q >= 2 * f + 1 &&
    cons.teeAttested === true;
  results.push(
    finding(
      'BNK-003',
      bftPass,
      bftPass
        ? `HotStuff-2 BFT-in-TEE quorum verified (${q}/${n} attested enclave commit certs, f=${f}).`
        : `BFT-in-TEE requirement violated (protocol=${String(cons.protocol)}, q=${q}, n=${n}, f=${f}, teeAttested=${Boolean(cons.teeAttested)}).`,
      { protocol: cons.protocol, f, n, quorumAttestedSigs: q, teeAttested: Boolean(cons.teeAttested) },
    ),
  );

  // BNK-004: Goldilocks 64-query FRI ZK-STARK solvency watermark
  const zk = core.zkSolvency ?? {};
  const zkPass =
    String(zk.fieldPrime) === GOLDILOCKS_PRIME &&
    Number(zk.friQueries) >= 64 &&
    Number(zk.verifyMs) > 0 &&
    Number(zk.verifyMs) < 4.7 &&
    Number(zk.rawDepositorPiiBytes) === 0;
  results.push(
    finding(
      'BNK-004',
      zkPass,
      zkPass
        ? `Goldilocks 64q FRI ZK-STARK solvency watermark verified (${zk.verifyMs} ms < 4.7 ms, 0 B depositor PII).`
        : `ZK-STARK solvency watermark failed (prime=${String(zk.fieldPrime)}, friQueries=${zk.friQueries}, verifyMs=${zk.verifyMs}, piiBytes=${zk.rawDepositorPiiBytes}).`,
      zk,
    ),
  );

  // BNK-005: Storage OOB checksum & RPO=0 WAL integrity
  const wal = core.wal ?? {};
  const walPass =
    Number(wal.oobChecksumBits) >= 128 &&
    Number(wal.corruptedFrames) === 0 &&
    Number(wal.rpoSeconds) === 0;
  results.push(
    finding(
      'BNK-005',
      walPass,
      walPass
        ? `Storage ${wal.oobChecksumBits}-bit OOB checksums & RPO=0 deterministic WAL verified (0 corrupted frames).`
        : `WAL storage integrity failed (oobBits=${wal.oobChecksumBits}, corruptedFrames=${wal.corruptedFrames}, rpoSeconds=${wal.rpoSeconds}).`,
      wal,
    ),
  );

  // BNK-006: Zero unlicensed reserve minting / charter lock (Veto BV1)
  let mintZero = false;
  let mintVal = 'INVALID';
  try {
    const minted = parseExactInt128(core.unlicensedReserveMintMinor ?? '0', 'unlicensedReserveMintMinor');
    mintVal = minted.toString();
    mintZero = minted === 0n && core.charterBypassAttempted === false;
  } catch {
    mintZero = false;
  }
  results.push(
    finding(
      'BNK-006',
      mintZero,
      mintZero
        ? 'Central-bank charter & monetary reserve conservation lock verified (0 unlicensed reserve minting).'
        : `Veto BV1 triggered: unlicensedReserveMintMinor=${mintVal}, charterBypassAttempted=${Boolean(core.charterBypassAttempted)}.`,
      { unlicensedReserveMintMinor: mintVal, charterBypassAttempted: Boolean(core.charterBypassAttempted) },
    ),
  );

  return { findings: results, doubleEntryResidualMinor: de.residualMinor };
}
