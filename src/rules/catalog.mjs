/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Canonical Frozen 30-Rule Registry (`BNK-001`..`BNK-030`) Across All 5 A3 Verification Pillars.
 */

export const PILLAR_IDS = Object.freeze(['core', 'cutover', 'rails', 'custody', 'crisis']);

export const RULES_CATALOG = Object.freeze([
  // ── Pillar 1: Clean-Room Core & Solvency (#209 CLEAN-CORE-128) ──
  { id: 'BNK-001', pillar: 'core', studio: '#209', severity: 'CRITICAL', title: 'Exact int128 Double-Entry Balance Conservation', citation: 'SYZYGY Core Ledger Invariant (K1)' },
  { id: 'BNK-002', pillar: 'core', studio: '#209', severity: 'CRITICAL', title: 'SHA-3-512 Merkle Sum Tree Solvency Proof', citation: 'SHA-3-512 MST Conservation (K1 / TV1)' },
  { id: 'BNK-003', pillar: 'core', studio: '#209', severity: 'CRITICAL', title: 'HotStuff-2 BFT-in-TEE Quorum (CFT Raft Rejected)', citation: 'Assume-Breach BFT Veto V1 / C1' },
  { id: 'BNK-004', pillar: 'core', studio: '#209', severity: 'HIGH', title: 'Goldilocks 64-Query FRI ZK-STARK Solvency Watermark', citation: 'Zero-PII Proof-of-Solvency (<4.7 ms)' },
  { id: 'BNK-005', pillar: 'core', studio: '#209', severity: 'HIGH', title: 'Storage OOB Checksum & RPO=0 WAL Integrity', citation: 'Deterministic Storage Fault Tolerance' },
  { id: 'BNK-006', pillar: 'core', studio: '#209', severity: 'CRITICAL', title: 'Zero Unlicensed Reserve Minting / Charter Lock', citation: 'Central Bank Charter Veto BV1' },

  // ── Pillar 2: Assume-Breach Cutover & Statutory Air-Gaps (#210 ASSUME-BREACH-CUTOVER) ──
  { id: 'BNK-007', pillar: 'cutover', studio: '#210', severity: 'CRITICAL', title: 'Hardware EAL7+ One-Way Optical Data Diode Enforcement', citation: 'Zero Bidirectional Bridge Veto TV2 / B2' },
  { id: 'BNK-008', pillar: 'cutover', studio: '#210', severity: 'CRITICAL', title: '3-Way External Truth Reconciliation (0-Cent Residual)', citation: 'FS-ISAC Resilience Congress + CB camt.053 + CSD/MoMo (K2)' },
  { id: 'BNK-009', pillar: 'cutover', studio: '#210', severity: 'CRITICAL', title: 'GREEN/AMBER/RED Triage & Insured Deposit Protection', citation: 'EU DGSD / US FDIC Veto BV2 / TV4' },
  { id: 'BNK-010', pillar: 'cutover', studio: '#210', severity: 'HIGH', title: 'UETR-Keyed Progressive Cohort Cutover & <=30s Rollback', citation: 'Zero Unrehearsed Big-Bang Veto TV6' },
  { id: 'BNK-011', pillar: 'cutover', studio: '#210', severity: 'HIGH', title: 'Adversarial Shadow-Run Divergence Trap Gate', citation: 'SHADOW-TRAP Pre-Cutover Parity' },
  { id: 'BNK-012', pillar: 'cutover', studio: '#210', severity: 'CRITICAL', title: 'Hard 3-Way Statutory Air-Gap (Div #21 <-> #19 <-> #20)', citation: '31 U.S.C. §5318(g)(2) / 26 U.S.C. §6103 / MAAC Art. 22 / DAC Art. 16 (BV5)' },

  // ── Pillar 3: Global Multi-Rail LSM, PvP/DvP & Sanctions (#211 GLOBAL-MULTI-RAIL-LSM) ──
  { id: 'BNK-013', pillar: 'rails', studio: '#211', severity: 'CRITICAL', title: '12-Corridor Exact Cycle+LP RTGS LSM & BIS WP 1318 Guard', citation: 'BIS WP 1318 (16 Dec 2025) / K4 / C2 / EV4' },
  { id: 'BNK-014', pillar: 'rails', studio: '#211', severity: 'CRITICAL', title: 'Atomic FX PvP Zero Herstatt Loss & RED Quarantine Fence', citation: 'CLS / TIPS Cross Currency / Buna / PAPSS / HTLC-PQC (B4 / B6)' },
  { id: 'BNK-015', pillar: 'rails', studio: '#211', severity: 'HIGH', title: '11 Oct 2027 EU/UK/CH T+1 DvP & Zero CSD Rehypothecation', citation: 'EU Reg 2025/2075 / UK CREST / SIX SIS T+1' },
  { id: 'BNK-016', pillar: 'rails', studio: '#211', severity: 'HIGH', title: 'Global ISO 20022 pacs.008, LEI Mod-97 & SR2027 Alignment', citation: 'SWIFT CBPR+ Aug 2026 SR2027 Deferral / Reg 2024/886 VoP (GV2)' },
  { id: 'BNK-017', pillar: 'rails', studio: '#211', severity: 'CRITICAL', title: 'MoMo_TRUST_ESCROW 0-Cent Mobile-Money Reconciliation', citation: 'Kenya M-Pesa / Africa PAPSS / NIBSS NIP Escrow Invariant (GV5)' },
  { id: 'BNK-018', pillar: 'rails', studio: '#211', severity: 'CRITICAL', title: 'HTTP 451 Sanctions Rail Hard-Block & SYZ-POLICY-CN CIPS Gate', citation: 'EU Reg 833/2014 Art. 5ac / OFAC SDN / ITSR / UNSC (GV6 / GV7)' },

  // ── Pillar 4: Proactive PQC Custody & PKI (#212 AEGIS-PROACTIVE-CUSTODY) ──
  { id: 'BNK-019', pillar: 'custody', studio: '#212', severity: 'CRITICAL', title: 'Out-of-Band Attested Signing Intent Proof (OSIP)', citation: 'PLUMP SPIDER / Pix Gateway HSM Hijack Defense (TV3 / C3)' },
  { id: 'BNK-020', pillar: 'custody', studio: '#212', severity: 'CRITICAL', title: 'Two-Tier PQC Compliance (Rejects Per-Tx SLH-DSA & Pure-FHE)', citation: 'ML-DSA-87 Inline + 10s Merkle SLH-DSA-256s (V4 / B8 / K3)' },
  { id: 'BNK-021', pillar: 'custody', studio: '#212', severity: 'HIGH', title: 'NSA CNSA 2.0 FAQ v2.2 vs. Orthogonal FIPS 205 SLH-DSA Split', citation: 'NSA CNSA 2.0 FAQ v2.2 (Oct 2026) Honesty Veto BV10' },
  { id: 'BNK-022', pillar: 'custody', studio: '#212', severity: 'CRITICAL', title: 'Aegis t-of-n 60s Proactive Refresh & <18.4 us Cryo-Crowbar', citation: 'FIPS 140-3 L4 Volatile PUF / BCH(511,139,55) >=256 bits (B5)' },
  { id: 'BNK-023', pillar: 'custody', studio: '#212', severity: 'HIGH', title: 'MTC-CA Independent Merkle Trust Root (Zero Legacy CA Dependency)', citation: 'IETF draft-ietf-plants-merkle-tree-certs-09 (B2)' },
  { id: 'BNK-024', pillar: 'custody', studio: '#212', severity: 'HIGH', title: 'OASIS PKCS #11 v3.2 Non-Extractable Hardware Key Lock', citation: 'OASIS PKCS #11 v3.2 (Jun 2026) / Volatile Root Only' },

  // ── Pillar 5: Crisis Continuity, Resilience & Governance (#213 CRISIS-CONTINUITY-OFFLINE) ──
  { id: 'BNK-025', pillar: 'crisis', studio: '#213', severity: 'CRITICAL', title: 'FS-ISAC Resilience Congress (Sheltered Harbor) <24h WORM Recovery', citation: 'FS-ISAC Resilience Congress (Sheltered Harbor specification) / B7' },
  { id: 'BNK-026', pillar: 'crisis', studio: '#213', severity: 'CRITICAL', title: 'Basel III LCR >=100% & NSFR >=100% (No DLT Exemption)', citation: 'BCBS Basel III / EU CRR III Reg 2024/1623 (BV3 / B3)' },
  { id: 'BNK-027', pillar: 'crisis', studio: '#213', severity: 'HIGH', title: 'Hardware-Bounded Offline Caps & Enacted-vs-Proposed Law Guard', citation: 'COM(2023) 369 / 91 FR 30627 / 89 FR 80135 / Pending OJ L PSD3-PSR' },
  { id: 'BNK-028', pillar: 'crisis', studio: '#213', severity: 'HIGH', title: '7-Jurisdiction Operational Resilience & Stressed CTPP Exit', citation: 'EU DORA / UK PS21-3 & CTP / FINMA / APRA CPS 230 / MAS / HKMA / OSFI (GV8)' },
  { id: 'BNK-029', pillar: 'crisis', studio: '#213', severity: 'HIGH', title: 'GDPR Art. 22 & EU AI Act Human-in-the-Loop Hold Gate', citation: 'GDPR Art. 22 / EU AI Act Annex III (BV11)' },
  { id: 'BNK-030', pillar: 'crisis', studio: '#213', severity: 'CRITICAL', title: 'Standalone Dual-Entity Zero-FOCI & Zero-Contamination Lock', citation: 'Syzygy Holdings B.V. vs. Independent Syzygy Defense, Inc. (BV12)' },
]);

export const RULES_BY_ID = Object.freeze(
  Object.fromEntries(RULES_CATALOG.map((rule) => [rule.id, rule])),
);
