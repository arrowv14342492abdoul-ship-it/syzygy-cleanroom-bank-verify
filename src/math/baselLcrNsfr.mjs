/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Exact Basel III LCR/NSFR Digital-Run Verifier, T+1 VaR Margin Calculator & MoMo_TRUST_ESCROW Verifier.
 */

import { parseExactInt128 } from './int128Ledger.mjs';

export function verifyBaselLcrNsfr(liquiditySpec) {
  if (!liquiditySpec || typeof liquiditySpec !== 'object') {
    return {
      valid: false,
      lcrPostShockPct: 0,
      nsfrPct: 0,
      dltExemptsBaselClaim: true,
      reason: 'Missing crisis.liquidity specification',
    };
  }
  const hqla = Number(liquiditySpec.hqlaPostShockEurM);
  const netOutflows = Number(liquiditySpec.netCashOutflows30dEurM);
  const computedLcr =
    Number.isFinite(hqla) && Number.isFinite(netOutflows) && netOutflows > 0
      ? Number(((hqla / netOutflows) * 100).toFixed(2))
      : Number(liquiditySpec.lcrPostShockPct ?? 0);

  const asf = Number(liquiditySpec.availableStableFundingEurM);
  const rsf = Number(liquiditySpec.requiredStableFundingEurM);
  const computedNsfr =
    Number.isFinite(asf) && Number.isFinite(rsf) && rsf > 0
      ? Number(((asf / rsf) * 100).toFixed(2))
      : Number(liquiditySpec.nsfrPct ?? 0);

  const dltExempts = Boolean(liquiditySpec.dltExemptsBaselClaim);
  const valid = !dltExempts && computedLcr >= 100.0 && computedNsfr >= 100.0;

  return {
    valid,
    lcrPostShockPct: computedLcr,
    nsfrPct: computedNsfr,
    dltExemptsBaselClaim: dltExempts,
  };
}

/**
 * Verifies exact 0-cent conservation between mobile-money e-float wallets (e.g. M-Pesa / PAPSS)
 * and the underlying commercial-bank statutory trust escrow balance.
 */
export function verifyMomoTrustEscrow(momoSpec) {
  try {
    if (!momoSpec || typeof momoSpec !== 'object') {
      return { valid: false, driftMinor: 'INVALID', reason: 'Missing momoEscrow specification' };
    }
    const walletSum = parseExactInt128(momoSpec.walletFloatSumMinor, 'walletFloatSumMinor');
    const trustEscrow = parseExactInt128(momoSpec.bankTrustEscrowMinor, 'bankTrustEscrowMinor');
    const drift = walletSum - trustEscrow;
    const valid = walletSum >= 0n && trustEscrow >= 0n && drift === 0n;
    return {
      valid,
      walletFloatSumMinor: walletSum.toString(),
      bankTrustEscrowMinor: trustEscrow.toString(),
      driftMinor: drift.toString(),
    };
  } catch (err) {
    return {
      valid: false,
      driftMinor: 'INVALID',
      reason: err instanceof Error ? err.message : String(err),
    };
  }
}

export function computeT1VarReleasePct() {
  return Number(((1 - 1 / Math.SQRT2) * 100).toFixed(2));
}
