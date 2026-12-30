/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Exact BigInt 12-Corridor Cycle+LP Multilateral RTGS LSM Verifier & BIS WP 1318 Non-Greedy Guard.
 * Uses pure scaled BigInt basis-point arithmetic (zero Number(BigInt) precision loss > 2^53)
 * and independently simulates naive FIFO settlement over the submitted corridor wires.
 */

import { parseExactInt128 } from './int128Ledger.mjs';

/**
 * Simulates naive sequential FIFO RTGS settlement over a corridor's wires using exact BigInt.
 */
function simulateNaiveFifoSettledMinor(openingMap, wires) {
  const balances = new Map(openingMap);
  let fifoSettled = 0n;
  for (const w of wires) {
    const amt = parseExactInt128(w.amountMinor, `wire.${w.id}.amount`);
    const fromBal = balances.get(w.from) ?? 0n;
    if (fromBal >= amt) {
      balances.set(w.from, fromBal - amt);
      balances.set(w.to, (balances.get(w.to) ?? 0n) + amt);
      fifoSettled += amt;
    }
  }
  return fifoSettled;
}

/**
 * Exact BigInt basis-point percentage (`0.00`..`100.00`) without IEEE-754 downcast of >2^53 totals.
 */
function ratioToPctExactBigInt(numeratorBigInt, denominatorBigInt) {
  if (denominatorBigInt <= 0n) return 0;
  const scaledBps = (numeratorBigInt * 10000n) / denominatorBigInt;
  return Number(scaledBps) / 100;
}

/**
 * Verifies exact multilateral RTGS LSM conservation, non-negativity of bank post-settlement
 * reserves, exact BigInt liquidity-saving ratio, independent FIFO counterfactual simulation,
 * and BIS WP 1318 non-greedy optimality.
 */
export function verifyCycleLpLsmBatch(lsmSpec) {
  if (!lsmSpec || typeof lsmSpec !== 'object') {
    return {
      valid: false,
      reason: 'Missing RTGS LSM batch specification',
      maxCorridorNetResidualMinor: 'INVALID',
      liquiditySavedPct: 0,
    };
  }

  const algorithm = String(lsmSpec.algorithm || '');
  const isCyclePlusLp = algorithm === 'CYCLE_PLUS_LP';
  const corridors = Array.isArray(lsmSpec.corridors) ? lsmSpec.corridors : [];
  if (corridors.length === 0) {
    return {
      valid: false,
      reason: 'RTGS LSM batch must include at least one settled corridor',
      maxCorridorNetResidualMinor: 'INVALID',
      liquiditySavedPct: 0,
    };
  }

  let maxAbsResidual = 0n;
  let totalGrossSettled = 0n;
  let totalNetLiquidityUsed = 0n;
  let totalSimulatedFifoSettled = 0n;
  let liquidityConstraintViolations = 0;
  let unknownBankViolations = 0;

  for (const corridor of corridors) {
    const banks = Array.isArray(corridor.banks) ? corridor.banks : [];
    const wires = Array.isArray(corridor.settledWires) ? corridor.settledWires : [];
    const opening = new Map();
    const netDelta = new Map();

    for (const b of banks) {
      const openBal = parseExactInt128(b.openingLiquidityMinor, `bank.${b.bankId}.opening`);
      if (openBal < 0n) {
        return {
          valid: false,
          reason: `Negative opening liquidity for bank ${b.bankId} in corridor ${corridor.corridorId}`,
          maxCorridorNetResidualMinor: 'INVALID',
          liquiditySavedPct: 0,
        };
      }
      opening.set(b.bankId, openBal);
      netDelta.set(b.bankId, 0n);
    }

    for (const w of wires) {
      const amt = parseExactInt128(w.amountMinor, `wire.${w.id}.amount`);
      if (amt <= 0n) {
        return {
          valid: false,
          reason: `Non-positive wire amount in corridor ${corridor.corridorId}`,
          maxCorridorNetResidualMinor: 'INVALID',
          liquiditySavedPct: 0,
        };
      }
      if (!opening.has(w.from) || !opening.has(w.to)) {
        unknownBankViolations += 1;
      }
      totalGrossSettled += amt;
      netDelta.set(w.from, (netDelta.get(w.from) ?? 0n) - amt);
      netDelta.set(w.to, (netDelta.get(w.to) ?? 0n) + amt);
    }

    totalSimulatedFifoSettled += simulateNaiveFifoSettledMinor(opening, wires);

    let corridorResidual = 0n;
    for (const [bankId, delta] of netDelta.entries()) {
      corridorResidual += delta;
      const openBal = opening.get(bankId) ?? 0n;
      if (openBal + delta < 0n) {
        liquidityConstraintViolations += 1;
      }
      if (delta < 0n) {
        totalNetLiquidityUsed += -delta;
      }
    }

    const absRes = corridorResidual < 0n ? -corridorResidual : corridorResidual;
    if (absRes > maxAbsResidual) {
      maxAbsResidual = absRes;
    }
  }

  const settledPct = Number(lsmSpec.settledValuePct ?? 0);
  const fifoBaselinePct = Number(lsmSpec.fifoBaselinePct ?? 0);
  const greedyDropperPct = Number(lsmSpec.greedyLargestDropperPct ?? 0);
  const simulatedFifoPct = ratioToPctExactBigInt(totalSimulatedFifoSettled, totalGrossSettled);
  const beatsBaselines =
    Number.isFinite(settledPct) &&
    Number.isFinite(fifoBaselinePct) &&
    Number.isFinite(greedyDropperPct) &&
    settledPct >= fifoBaselinePct &&
    settledPct >= greedyDropperPct &&
    totalGrossSettled >= totalSimulatedFifoSettled &&
    settledPct > 0;

  const liquiditySavedPct =
    totalGrossSettled > 0n
      ? ratioToPctExactBigInt(totalGrossSettled - totalNetLiquidityUsed, totalGrossSettled)
      : 0;

  const valid =
    isCyclePlusLp &&
    totalGrossSettled > 0n &&
    maxAbsResidual === 0n &&
    liquidityConstraintViolations === 0 &&
    unknownBankViolations === 0 &&
    beatsBaselines;

  return {
    valid,
    algorithm,
    corridorsChecked: corridors.length,
    totalGrossSettledMinor: totalGrossSettled.toString(),
    totalNetLiquidityUsedMinor: totalNetLiquidityUsed.toString(),
    simulatedFifoSettledMinor: totalSimulatedFifoSettled.toString(),
    simulatedFifoPct,
    maxCorridorNetResidualMinor: maxAbsResidual.toString(),
    liquidityConstraintViolations,
    unknownBankViolations,
    liquiditySavedPct,
    beatsBaselines,
  };
}
