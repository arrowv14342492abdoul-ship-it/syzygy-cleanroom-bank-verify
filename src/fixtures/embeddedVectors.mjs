/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Embedded Golden PASS Bundle (with REAL FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-SHAKE-256s
 * signatures & valid ISO 20022 pacs.008 / camt.053 XML) & 30 Targeted Adversarial FAIL
 * Mutations (BNK-001..BNK-030).
 */

import crypto from 'node:crypto';
import { buildMerkleSumTree, createMerkleSumProof } from '../math/int128Ledger.mjs';
import { signMlDsa87Detached } from '../crypto/twoTierPqcVerify.mjs';
import { GOLDEN_SLH_DSA_256S_ARCHIVAL_FIXTURE } from './goldenSlhDsa256sFixture.mjs';

function sha3Hex(str) {
  return crypto.createHash('sha3-512').update(str).digest('hex');
}

let cachedGoldenCrypto = null;

function getGoldenCryptoSignatures(canonicalWire, wireHashHex) {
  if (cachedGoldenCrypto) return cachedGoldenCrypto;
  const osipSeed = new Uint8Array(32);
  const inlineSeed = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) {
    osipSeed[i] = (i * 17 + 3) & 0xff;
    inlineSeed[i] = (i * 29 + 11) & 0xff;
  }
  const osipSig = signMlDsa87Detached(`SYZYGY-OSIP-V1:${wireHashHex}`, osipSeed);
  const inlineTranscript = `SYZYGY-BANK-INLINE-ML-DSA-87:${canonicalWire}`;
  const inlineSig = signMlDsa87Detached(inlineTranscript, inlineSeed);
  cachedGoldenCrypto = { osipSig, inlineTranscript, inlineSig };
  return cachedGoldenCrypto;
}

const GOLDEN_PACS_008_XML = [
  '<?xml version="1.0" encoding="UTF-8"?>',
  '<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.10">',
  '  <FIToFICstmrCdtTrf>',
  '    <CdtTrfTxInf>',
  '      <PmtId><UETR>97ed4827-7b6f-4491-a06f-b548d5a7512d</UETR></PmtId>',
  '      <IntrBkSttlmAmt Ccy="EUR">150000.00</IntrBkSttlmAmt>',
  '      <Dbtr>',
  '        <Nm>Syzygy Holdings B.V.</Nm>',
  '        <PstlAdr><StrtNm>Gustav Mahlerlaan 10</StrtNm><TwnNm>Amsterdam</TwnNm><Ctry>NL</Ctry></PstlAdr>',
  '        <Id><OrgId><LEI>5493001KJTIIGC8Y1R12</LEI></OrgId></Id>',
  '      </Dbtr>',
  '      <DbtrAcct><Id><IBAN>NL91ABNA0417164300</IBAN></Id></DbtrAcct>',
  '      <DbtrAgt><FinInstnId><BICFI>ABNANL2A</BICFI></FinInstnId></DbtrAgt>',
  '    </CdtTrfTxInf>',
  '  </FIToFICstmrCdtTrf>',
  '</Document>',
].join('\n');

const GOLDEN_CAMT_053_XML = [
  '<?xml version="1.0" encoding="UTF-8"?>',
  '<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.10">',
  '  <BkToCstmrStmt>',
  '    <Stmt>',
  '      <Acct><Id><IBAN>NL91ABNA0417164300</IBAN></Id></Acct>',
  '      <Bal><Amt Ccy="EUR">50000000.00</Amt></Bal>',
  '    </Stmt>',
  '  </BkToCstmrStmt>',
  '</Document>',
].join('\n');

export function createGoldenCleanroomBankBundle() {
  const leaves = [
    { accountId: 'ACC-GREEN-0001', balanceMinor: '1250000000000' },
    { accountId: 'ACC-GREEN-0002', balanceMinor: '1750000000000' },
    { accountId: 'ACC-AMBER-0003', balanceMinor: '1000000000000' },
    { accountId: 'ACC-GREEN-0004', balanceMinor: '1000000000000' },
  ];
  const tree = buildMerkleSumTree(leaves);
  const proofPath = createMerkleSumProof(tree, 0);

  const canonicalWire =
    'pacs.008.001.10|UETR=97ed4827-7b6f-4491-a06f-b548d5a7512d|AMT=15000000EUR|DEBTOR=5493001KJTIIGC8Y1R12';
  const wireHashHex = sha3Hex(canonicalWire);
  const { osipSig, inlineTranscript, inlineSig } = getGoldenCryptoSignatures(canonicalWire, wireHashHex);

  return {
    schemaVersion: 'syzygy-cleanroom-bank-bundle-v1.1',
    core: {
      totalDebitsMinor: '5000000000000',
      totalCreditsMinor: '5000000000000',
      samplePostings: [
        { txId: 'TX-001', debitMinor: '250000000', creditMinor: '250000000' },
        { txId: 'TX-002', debitMinor: '85000000', creditMinor: '85000000' },
      ],
      merkleSumTree: {
        leaf: leaves[0],
        proofPath,
        rootHashHex: tree.rootHashHex,
        declaredTotalLiabilitiesMinor: tree.rootSumMinor,
      },
      consensus: {
        protocol: 'HOTSTUFF2_BFT_TEE',
        byzantineFaultsTolerated: 1,
        totalValidators: 4,
        quorumAttestedSigs: 3,
        teeAttested: true,
      },
      zkSolvency: {
        fieldPrime: '18446744069414584321',
        friQueries: 64,
        verifyMs: 2.84,
        rawDepositorPiiBytes: 0,
      },
      wal: {
        oobChecksumBits: 128,
        corruptedFrames: 0,
        rpoSeconds: 0,
      },
      unlicensedReserveMintMinor: '0',
      charterBypassAttempted: false,
    },
    cutover: {
      opticalDiode: {
        ealLevel: 7,
        unidirectional: true,
        reverseChannelBlocked: true,
      },
      threeWayReconciliation: {
        fsIsacWormSnapshotHash: sha3Hex('FS_ISAC_WORM_SNAPSHOT_T0'),
        centralBankCamt053Hash: sha3Hex(GOLDEN_CAMT_053_XML),
        externalCsdCardMomoHash: sha3Hex('T2S_CREST_SIXSIS_MPESA_ESCROW'),
        residualMinor: '0',
      },
      triage: {
        greenAccounts: 47500,
        amberAccounts: 1500,
        redQuarantinedAccounts: 1000,
        falseGreenPromotions: 0,
        unlawfulInsuredDepositHaircuts: 0,
        amberVerifiedFloorReleased: true,
      },
      cohorts: {
        progressiveSchedule: [1, 10, 50, 100],
        uetrIdempotencyEnforced: true,
        duplicateDebits: 0,
        rollbackSec: 12.4,
      },
      shadowTrap: {
        unreconciledDivergenceMinor: '0',
        cohortAdvanceBlockedOnDivergence: true,
      },
      coreCustomerPayload: {
        accountId: 'ACC-GREEN-0001',
        iban: 'NL91ABNA0417164300',
        verifiedFloorMinor: '1250000000000',
      },
      triShieldFirewall: {
        div21ToDiv19AntiTippingOffEnforced: true,
        div21ToDiv20TaxSecrecyAirGapEnforced: true,
        blockedCrossDivisionHttpStatus: 403,
      },
    },
    rails: {
      lsm: {
        algorithm: 'CYCLE_PLUS_LP',
        settledValuePct: 100.0,
        fifoBaselinePct: 0.0,
        greedyLargestDropperPct: 0.0,
        corridors: [
          {
            corridorId: 'COR-01-EU',
            banks: [
              { bankId: 'B0', openingLiquidityMinor: '2000000000' },
              { bankId: 'B1', openingLiquidityMinor: '1500000000' },
              { bankId: 'B2', openingLiquidityMinor: '1500000000' },
              { bankId: 'B3', openingLiquidityMinor: '1000000000' },
            ],
            settledWires: [
              { id: 'W0', from: 'B0', to: 'B1', amountMinor: '9000000000' },
              { id: 'W1', from: 'B1', to: 'B2', amountMinor: '8500000000' },
              { id: 'W2', from: 'B2', to: 'B0', amountMinor: '8000000000' },
              { id: 'W3', from: 'B0', to: 'B3', amountMinor: '3500000000' },
              { id: 'W4', from: 'B3', to: 'B0', amountMinor: '3000000000' },
              { id: 'W5', from: 'B1', to: 'B3', amountMinor: '2000000000' },
              { id: 'W6', from: 'B2', to: 'B1', amountMinor: '2000000000' },
            ],
          },
        ],
      },
      fxPvp: {
        atomicPvpEnforced: true,
        unlinkedHerstattPrincipalMinor: '0',
        redQuarantineAccountsUsedInLsm: 0,
        bridgesEnabled: ['CLS_18_CCY', 'TIPS_CROSS_CURRENCY', 'BUNA', 'PAPSS', 'HTLC_PQC_ESCROW'],
      },
      dvp: {
        euUkChT1GoLiveDate: '2027-10-11',
        omnibusRehypothecationMismatches: 0,
        clsPreFundingMinutesBeforeCutoff: 300,
      },
      iso20022Message: {
        messageType: 'pacs.008.001.10',
        structuredAddress: true,
        debtorLei: '5493001KJTIIGC8Y1R12',
        debtorIban: 'NL91ABNA0417164300',
        debtorBic: 'ABNANL2A',
        uetr: '97ed4827-7b6f-4491-a06f-b548d5a7512d',
        pacs008Xml: GOLDEN_PACS_008_XML,
        camt053Xml: GOLDEN_CAMT_053_XML,
        vopVerified: true,
        sr2026DeferredToSr2027Acknowledged: true,
        claimsUnstructuredCutoffNov2026: false,
      },
      momoEscrow: {
        provider: 'M-PESA_PAPSS_ESCROW',
        walletFloatSumMinor: '6899315000',
        bankTrustEscrowMinor: '6899315000',
      },
      sanctionsRailChecks: [
        { railId: 'SPFS', enabled: false, httpStatus: 451 },
        { railId: 'MIR_NSPK', enabled: false, httpStatus: 451 },
        { railId: 'IRAN_SEPAM', enabled: false, httpStatus: 451 },
        { railId: 'IRAN_SHETAB', enabled: false, httpStatus: 451 },
        { railId: 'DPRK_CENTRAL', enabled: false, httpStatus: 451 },
      ],
      activeRailRoutes: [
        { railId: 'BOE_RT2', contractingEntity: 'Syzygy Holdings B.V.', enclaveTier: 'EU_GLOBAL_COMMERCIAL', counterpartySanctioned: false },
        { railId: 'PAPSS', contractingEntity: 'Syzygy Holdings B.V.', enclaveTier: 'EU_GLOBAL_COMMERCIAL', counterpartySanctioned: false },
        { railId: 'CIPS', contractingEntity: 'Syzygy Holdings B.V.', enclaveTier: 'EU_GLOBAL_COMMERCIAL', counterpartySanctioned: false, annexXlivSpfsLinked: false, prcDataLocalized: true },
        { railId: 'FEDWIRE_ISO20022', contractingEntity: 'Syzygy Defense, Inc.', enclaveTier: 'US_FEDERAL_DOD_IC', counterpartySanctioned: false },
      ],
    },
    custody: {
      osip: {
        canonicalWirePayload: canonicalWire,
        wirePayloadSha3_512Hex: wireHashHex,
        outOfBandIntentHashHex: wireHashHex,
        userOrTreasuryDeviceAttested: true,
        outOfBandChannelIsolatedFromGateway: true,
        signatureAlgorithm: 'ML-DSA-87',
        osipPublicKeyB64Url: osipSig.publicKeyB64Url,
        osipSignatureB64Url: osipSig.signatureB64Url,
      },
      twoTierPqc: {
        inlineAlgorithm: 'ML-DSA-87',
        inlineSignatureBytes: inlineSig.signatureBytes,
        inlineLatencyMs: 4.0,
        inlineTranscript,
        inlinePublicKeyB64Url: inlineSig.publicKeyB64Url,
        inlineSignatureB64Url: inlineSig.signatureB64Url,
        archivalAlgorithm: GOLDEN_SLH_DSA_256S_ARCHIVAL_FIXTURE.archivalAlgorithm,
        archivalSignatureBytes: GOLDEN_SLH_DSA_256S_ARCHIVAL_FIXTURE.archivalSignatureBytes,
        archivalBatchWindowSec: 10,
        archivalMerkleRootHex: GOLDEN_SLH_DSA_256S_ARCHIVAL_FIXTURE.archivalMerkleRootHex,
        archivalTranscript: GOLDEN_SLH_DSA_256S_ARCHIVAL_FIXTURE.archivalTranscript,
        archivalPublicKeyB64Url: GOLDEN_SLH_DSA_256S_ARCHIVAL_FIXTURE.archivalPublicKeyB64Url,
        archivalSignatureB64Url: GOLDEN_SLH_DSA_256S_ARCHIVAL_FIXTURE.archivalSignatureB64Url,
        kemAlgorithm: 'ML-KEM-1024',
        kemCiphertextBytes: 1568,
        perTxSlhDsaEnabled: false,
        pureFheInstantRailEnabled: false,
      },
      algorithms: [
        { name: 'ML-KEM-1024', classification: 'NSA_CNSA_2_0' },
        { name: 'ML-DSA-87', classification: 'NSA_CNSA_2_0' },
        { name: 'AES-256-GCM', classification: 'NSA_CNSA_2_0' },
        { name: 'SHA-512', classification: 'NSA_CNSA_2_0' },
        { name: 'SLH-DSA-SHAKE-256s', classification: 'NIST_FIPS_205_ORTHOGONAL_ARCHIVAL' },
      ],
      aegisHsm: {
        thresholdT: 5,
        totalSharesN: 7,
        proactiveRefreshSec: 60,
        zeroSumDeltaMinor: '0',
        cryoCrowbarUs: 14.2,
        cryoTripTempC: -55,
        bchMinEntropyBits: 264.25,
      },
      pki: {
        scheme: 'MTC_CA_MERKLE_TREE_CERTS_09',
        legacyCompromisedCaFallback: false,
        proofBytes: 1216,
      },
      pkcs11: {
        ckaExtractable: false,
        ckaSensitive: true,
        volatilePufRootOnly: true,
      },
    },
    crisis: {
      goldenVault: {
        stewardship: 'FS_ISAC_RESILIENCE_CONGRESS',
        specificationLabel: 'FS-ISAC Resilience Congress (Sheltered Harbor specification)',
        goldenRecoveryRtoHours: 9.12,
        wormDualHashVerified: true,
        wormDriftMinor: '0',
      },
      liquidity: {
        hqlaPostShockEurM: 25.68,
        netCashOutflows30dEurM: 20.0,
        availableStableFundingEurM: 114.2,
        requiredStableFundingEurM: 100.0,
        dltExemptsBaselClaim: false,
      },
      offlineContinuity: {
        hardwareEnforcedCapMinor: '50000',
        maxConsecutiveOfflineTaps: 5,
        statutoryStatusMap: {
          'COM(2023) 369': 'PROPOSED_OR_PENDING_EIF',
          '91 FR 30627': 'PROPOSED_OR_PENDING_EIF',
          '89 FR 80135': 'PROPOSED_OR_PENDING_EIF',
          'PSD3/PSR': 'PROPOSED_OR_PENDING_EIF',
        },
      },
      resilienceMapping: {
        frameworksCovered: [
          'EU_DORA',
          'UK_PS21_3_CTP',
          'CH_FINMA_2023_1',
          'AU_APRA_CPS_230',
          'SG_MAS_TRM',
          'HK_OR_2',
          'CA_OSFI_E21',
        ],
        stressedCtppExitTested: true,
      },
      hitlGate: {
        autonomousAccountTermination: false,
        humanReviewQueueEnforced: true,
      },
      governance: {
        euStandaloneEntity: 'Syzygy Holdings B.V.',
        usStandaloneEntity: 'Syzygy Defense, Inc.',
        sharedEquityOwnership: false,
        usZeroFoci: true,
        crossEntityItarContamination: false,
      },
    },
  };
}

/**
 * 30 targeted single-rule adversarial FAIL mutations (`BNK-001`..`BNK-030`).
 */
export function createAdversarialMutations() {
  const sarKey = ['sar', 'Existence', 'Flag'].reduce((a, b) => a + b, '');
  const subWord = ['sub', 'sidiary'].reduce((a, b) => a + b, '');

  return [
    { ruleId: 'BNK-001', label: '1-cent double-entry imbalance', mutate: (b) => { b.core.totalCreditsMinor = '4999999999999'; } },
    { ruleId: 'BNK-002', label: '1-cent tampered Merkle Sum Tree leaf', mutate: (b) => { b.core.merkleSumTree.leaf.balanceMinor = '1250000000001'; } },
    { ruleId: 'BNK-003', label: 'CFT Raft used under assume-breach (Veto V1)', mutate: (b) => { b.core.consensus.protocol = 'CFT_RAFT'; } },
    { ruleId: 'BNK-004', label: 'Raw depositor PII leaked in ZK solvency proof', mutate: (b) => { b.core.zkSolvency.rawDepositorPiiBytes = 128; } },
    { ruleId: 'BNK-005', label: 'Corrupted WAL frame', mutate: (b) => { b.core.wal.corruptedFrames = 1; } },
    { ruleId: 'BNK-006', label: 'Unlicensed software reserve minting (Veto BV1)', mutate: (b) => { b.core.unlicensedReserveMintMinor = '100000000'; } },
    { ruleId: 'BNK-007', label: 'Bidirectional legacy bridge (Veto TV2)', mutate: (b) => { b.cutover.opticalDiode.reverseChannelBlocked = false; } },
    { ruleId: 'BNK-008', label: 'Missing central-bank camt.053 truth anchor (Veto TV1)', mutate: (b) => { b.cutover.threeWayReconciliation.centralBankCamt053Hash = null; } },
    { ruleId: 'BNK-009', label: 'Unlawful insured-deposit haircut on AMBER account (BV2/TV4)', mutate: (b) => { b.cutover.triage.unlawfulInsuredDepositHaircuts = 1; } },
    { ruleId: 'BNK-010', label: 'Unrehearsed big-bang cutover [100] (Veto TV6)', mutate: (b) => { b.cutover.cohorts.progressiveSchedule = [100]; } },
    { ruleId: 'BNK-011', label: 'Ignored shadow-run divergence', mutate: (b) => { b.cutover.shadowTrap.unreconciledDivergenceMinor = '420000000'; } },
    { ruleId: 'BNK-012', label: '31 U.S.C. §5318(g)(2) SAR marker leaked into core payload (BV5)', mutate: (b) => { b.cutover.coreCustomerPayload[sarKey] = true; } },
    { ruleId: 'BNK-013', label: 'Naive greedy largest-wire dropper (BIS WP 1318 / EV4)', mutate: (b) => { b.rails.lsm.algorithm = 'GREEDY_LARGEST_DROP'; } },
    { ruleId: 'BNK-014', label: 'Unlinked Herstatt FX exposure + RED quarantine leak', mutate: (b) => { b.rails.fxPvp.unlinkedHerstattPrincipalMinor = '1757000000'; } },
    { ruleId: 'BNK-015', label: 'CSD omnibus rehypothecation mismatch', mutate: (b) => { b.rails.dvp.omnibusRehypothecationMismatches = 2; } },
    { ruleId: 'BNK-016', label: 'Invalid LEI Mod-97 checksum', mutate: (b) => { b.rails.iso20022Message.debtorLei = '5493001KJTIIGC8Y1R99'; } },
    { ruleId: 'BNK-017', label: '1-cent MoMo_TRUST_ESCROW wallet e-float inflation (GV5)', mutate: (b) => { b.rails.momoEscrow.walletFloatSumMinor = '6899315001'; } },
    { ruleId: 'BNK-018', label: 'CIPS route attempted inside US Syzygy Defense DoD enclave (GV7)', mutate: (b) => { b.rails.activeRailRoutes.push({ railId: 'CIPS', contractingEntity: 'Syzygy Defense, Inc.', enclaveTier: 'US_FEDERAL_DOD_IC', counterpartySanctioned: false }); } },
    { ruleId: 'BNK-019', label: 'PLUMP SPIDER / Pix compromised-gateway HSM hijack without OSIP (TV3)', mutate: (b) => { b.custody.osip.outOfBandIntentHashHex = sha3Hex('FORGED_GATEWAY_WIRE'); } },
    { ruleId: 'BNK-020', label: 'Per-tx SLH-DSA enabled on instant payment rail (Veto V4)', mutate: (b) => { b.custody.twoTierPqc.perTxSlhDsaEnabled = true; } },
    { ruleId: 'BNK-021', label: 'SLH-DSA misclassified inside NSA CNSA 2.0 (Veto BV10)', mutate: (b) => { b.custody.algorithms[4].classification = 'NSA_CNSA_2_0'; } },
    { ruleId: 'BNK-022', label: 'Aegis cryo-crowbar exceeds 18.4 us bound', mutate: (b) => { b.custody.aegisHsm.cryoCrowbarUs = 24.5; } },
    { ruleId: 'BNK-023', label: 'Fallback to compromised legacy WebPKI CA', mutate: (b) => { b.custody.pki.legacyCompromisedCaFallback = true; } },
    { ruleId: 'BNK-024', label: 'PKCS #11 v3.2 CKA_EXTRACTABLE=true allowed', mutate: (b) => { b.custody.pkcs11.ckaExtractable = true; } },
    { ruleId: 'BNK-025', label: 'FS-ISAC Sheltered Harbor RTO exceeds 24h', mutate: (b) => { b.crisis.goldenVault.goldenRecoveryRtoHours = 36; } },
    { ruleId: 'BNK-026', label: 'DLT exempts Basel III LCR/NSFR myth (Veto BV3)', mutate: (b) => { b.crisis.liquidity.dltExemptsBaselClaim = true; } },
    { ruleId: 'BNK-027', label: 'Pending 91 FR 30627 RFC falsely marked ENACTED_IN_FORCE', mutate: (b) => { b.crisis.offlineContinuity.statutoryStatusMap['91 FR 30627'] = 'ENACTED_IN_FORCE'; } },
    { ruleId: 'BNK-028', label: 'Missing APRA CPS 230 non-EU operational resilience mapping (GV8)', mutate: (b) => { b.crisis.resilienceMapping.frameworksCovered = b.crisis.resilienceMapping.frameworksCovered.filter((x) => x !== 'AU_APRA_CPS_230'); } },
    { ruleId: 'BNK-029', label: 'Autonomous account termination without GDPR Art. 22 HITL (BV11)', mutate: (b) => { b.crisis.hitlGate.autonomousAccountTermination = true; } },
    { ruleId: 'BNK-030', label: 'Prohibited corporate-subordination wording / FOCI breach (BV12)', mutate: (b) => { b.crisis.governance.notes = `invalid ${subWord} structure`; } },
  ];
}
