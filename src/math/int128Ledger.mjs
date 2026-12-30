/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Exact BigInt (`int128`-safe) Double-Entry Conservation & SHA-3-512 Merkle Sum Tree Verifier.
 */

import crypto from 'node:crypto';

const INT128_MIN = -(1n << 127n);
const INT128_MAX = (1n << 127n) - 1n;
const INTEGER_STR_RE = /^-?\d+$/;

export function parseExactInt128(value, label = 'amount') {
  if (typeof value === 'bigint') {
    if (value < INT128_MIN || value > INT128_MAX) {
      throw new RangeError(`${label} exceeds signed int128 bounds`);
    }
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) {
      throw new TypeError(`${label} must be an exact integer string or BigInt (unsafe number rejected)`);
    }
    return BigInt(value);
  }
  if (typeof value === 'string' && INTEGER_STR_RE.test(value.trim())) {
    const parsed = BigInt(value.trim());
    if (parsed < INT128_MIN || parsed > INT128_MAX) {
      throw new RangeError(`${label} exceeds signed int128 bounds`);
    }
    return parsed;
  }
  throw new TypeError(`${label} must be a canonical integer string or BigInt`);
}

export function sha3_512Hex(data) {
  return crypto.createHash('sha3-512').update(data).digest('hex');
}

export function hashMerkleSumLeaf(accountId, balanceMinor) {
  const bal = parseExactInt128(balanceMinor, 'leaf.balanceMinor');
  return {
    hashHex: sha3_512Hex(`SYZ_MST_LEAF|${String(accountId)}|${bal.toString()}`),
    sumMinor: bal,
  };
}

export function hashMerkleSumNode(leftHashHex, leftSumMinor, rightHashHex, rightSumMinor) {
  const lSum = parseExactInt128(leftSumMinor, 'leftSumMinor');
  const rSum = parseExactInt128(rightSumMinor, 'rightSumMinor');
  const total = lSum + rSum;
  if (total < INT128_MIN || total > INT128_MAX) {
    throw new RangeError('Merkle Sum Tree node sum exceeds signed int128 bounds');
  }
  return {
    hashHex: sha3_512Hex(
      `SYZ_MST_NODE|${leftHashHex}|${lSum.toString()}|${rightHashHex}|${rSum.toString()}|${total.toString()}`,
    ),
    sumMinor: total,
  };
}

/**
 * Deterministic SHA-3-512 Merkle Sum Tree builder for golden fixtures & offline verification.
 */
export function buildMerkleSumTree(leaves) {
  if (!Array.isArray(leaves) || leaves.length === 0) {
    throw new Error('Merkle Sum Tree requires at least 1 leaf');
  }
  const levels = [];
  let current = leaves.map((leaf) => hashMerkleSumLeaf(leaf.accountId, leaf.balanceMinor));
  levels.push(current);

  while (current.length > 1) {
    const next = [];
    for (let i = 0; i < current.length; i += 2) {
      const left = current[i];
      const right = current[i + 1] ?? { hashHex: sha3_512Hex('SYZ_MST_PAD|0'), sumMinor: 0n };
      next.push(hashMerkleSumNode(left.hashHex, left.sumMinor, right.hashHex, right.sumMinor));
    }
    levels.push(next);
    current = next;
  }

  return {
    rootHashHex: current[0].hashHex,
    rootSumMinor: current[0].sumMinor.toString(),
    depth: levels.length - 1,
    levels,
  };
}

/**
 * Generates an inclusion proof for a given leaf index from a built Merkle Sum Tree.
 */
export function createMerkleSumProof(tree, leafIndex) {
  const path = [];
  let idx = leafIndex;
  for (let lvl = 0; lvl < tree.levels.length - 1; lvl += 1) {
    const nodes = tree.levels[lvl];
    const isRight = idx % 2 === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1;
    const sibling = nodes[siblingIdx] ?? { hashHex: sha3_512Hex('SYZ_MST_PAD|0'), sumMinor: 0n };
    path.push({
      side: isRight ? 'left' : 'right',
      hashHex: sibling.hashHex,
      sumMinor: sibling.sumMinor.toString(),
    });
    idx = Math.floor(idx / 2);
  }
  return path;
}

/**
 * Verifies exact BigInt double-entry debit/credit conservation.
 */
export function verifyDoubleEntryInt128(coreLedger) {
  try {
    const debits = parseExactInt128(coreLedger?.totalDebitsMinor, 'totalDebitsMinor');
    const credits = parseExactInt128(coreLedger?.totalCreditsMinor, 'totalCreditsMinor');
    const residual = debits - credits;
    let postingsValid = true;
    let postingDebitSum = 0n;
    let postingCreditSum = 0n;
    if (Array.isArray(coreLedger?.samplePostings)) {
      for (const p of coreLedger.samplePostings) {
        const d = parseExactInt128(p?.debitMinor, 'posting.debitMinor');
        const c = parseExactInt128(p?.creditMinor, 'posting.creditMinor');
        if (d < 0n || c < 0n || d !== c) {
          postingsValid = false;
          break;
        }
        postingDebitSum += d;
        postingCreditSum += c;
        if (postingDebitSum > INT128_MAX || postingCreditSum > INT128_MAX) {
          throw new RangeError('samplePostings aggregate exceeds signed int128 bounds');
        }
      }
      if (postingDebitSum > debits || postingCreditSum > credits) {
        postingsValid = false;
      }
    }
    return {
      valid: residual === 0n && debits >= 0n && postingsValid,
      debitsMinor: debits.toString(),
      creditsMinor: credits.toString(),
      residualMinor: residual.toString(),
      samplePostingSumMinor: postingDebitSum.toString(),
      postingsValid,
    };
  } catch (err) {
    return {
      valid: false,
      debitsMinor: 'NaN',
      creditsMinor: 'NaN',
      residualMinor: 'INVALID',
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Verifies a SHA-3-512 Merkle Sum Tree inclusion proof and checks 0-cent sum conservation.
 */
export function verifyMerkleSumProof(mstSpec) {
  try {
    if (!mstSpec || !mstSpec.leaf || !Array.isArray(mstSpec.proofPath)) {
      return { valid: false, reason: 'Missing Merkle Sum Tree leaf or proofPath' };
    }
    let current = hashMerkleSumLeaf(mstSpec.leaf.accountId, mstSpec.leaf.balanceMinor);
    if (current.sumMinor < 0n) {
      return { valid: false, reason: 'Negative leaf balance rejected in solvency tree' };
    }
    for (const step of mstSpec.proofPath) {
      const sibSum = parseExactInt128(step.sumMinor, 'proofStep.sumMinor');
      if (sibSum < 0n) {
        return { valid: false, reason: 'Negative sibling sum rejected in solvency tree' };
      }
      if (step.side === 'left') {
        current = hashMerkleSumNode(step.hashHex, sibSum, current.hashHex, current.sumMinor);
      } else if (step.side === 'right') {
        current = hashMerkleSumNode(current.hashHex, current.sumMinor, step.hashHex, sibSum);
      } else {
        return { valid: false, reason: `Invalid proof step side: ${String(step.side)}` };
      }
    }
    const declaredLiab = parseExactInt128(
      mstSpec.declaredTotalLiabilitiesMinor,
      'declaredTotalLiabilitiesMinor',
    );
    const rootMatches = current.hashHex === String(mstSpec.rootHashHex || '').toLowerCase();
    const sumDrift = current.sumMinor - declaredLiab;
    return {
      valid: rootMatches && sumDrift === 0n,
      computedRootHashHex: current.hashHex,
      computedRootSumMinor: current.sumMinor.toString(),
      sumDriftMinor: sumDrift.toString(),
      rootMatches,
    };
  } catch (err) {
    return {
      valid: false,
      reason: err instanceof Error ? err.message : String(err),
    };
  }
}
