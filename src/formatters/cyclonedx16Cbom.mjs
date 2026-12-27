/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * OWASP CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) Formatter.
 * Strictly separates NSA CNSA 2.0 FAQ v2.2 algorithms from orthogonal NIST FIPS 205 SLH-DSA archival.
 */

import crypto from 'node:crypto';

export function formatCycloneDx16Cbom(auditResult) {
  const serialUuid = crypto.randomUUID();
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${serialUuid}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      component: {
        type: 'application',
        name: '@syzygy-pqc/cleanroom-bank-verify',
        version: '1.0.0',
        licenses: [{ license: { id: 'Apache-2.0' } }],
        description:
          'Sovereign Clean-Room Banking Cryptographic Inventory (NSA CNSA 2.0 FAQ v2.2 + Orthogonal NIST FIPS 205 SLH-DSA Archival)',
      },
      properties: [
        { name: 'syzygy:audit-status', value: String(auditResult?.status ?? 'PASS') },
        {
          name: 'syzygy:vault-specification',
          value: 'FS-ISAC Resilience Congress (Sheltered Harbor specification)',
        },
        {
          name: 'syzygy:dual-entity-publishers',
          value: 'Syzygy Holdings B.V. (Standalone EU) | Syzygy Defense, Inc. (Standalone US)',
        },
      ],
    },
    components: [
      {
        type: 'cryptographic-asset',
        name: 'ML-KEM-1024',
        version: 'FIPS-203',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'kem',
            parameterSetIdentifier: '1024',
            nistQuantumSecurityLevel: 5,
          },
        },
        properties: [
          { name: 'syzygy:suite-classification', value: 'NSA_CNSA_2_0_APPROVED' },
          { name: 'syzygy:ciphertext-bytes', value: '1568' },
          { name: 'syzygy:role', value: 'HNDL key encapsulation & interbank enclave transport' },
        ],
      },
      {
        type: 'cryptographic-asset',
        name: 'ML-DSA-87',
        version: 'FIPS-204',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'signature',
            parameterSetIdentifier: '87',
            nistQuantumSecurityLevel: 5,
          },
        },
        properties: [
          { name: 'syzygy:suite-classification', value: 'NSA_CNSA_2_0_APPROVED' },
          { name: 'syzygy:signature-bytes', value: '4627' },
          { name: 'syzygy:role', value: 'Inline instant-rail signing, HotStuff-2 QCs & OSIP intent proofs (<15 ms)' },
        ],
      },
      {
        type: 'cryptographic-asset',
        name: 'AES-256-GCM',
        version: 'NIST-SP-800-38D',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'ae',
            parameterSetIdentifier: '256',
            nistQuantumSecurityLevel: 5,
          },
        },
        properties: [
          { name: 'syzygy:suite-classification', value: 'NSA_CNSA_2_0_APPROVED' },
          { name: 'syzygy:role', value: 'Symmetric enclave & optical-diode transport encryption' },
        ],
      },
      {
        type: 'cryptographic-asset',
        name: 'SHA-512||SHA3-512',
        version: 'FIPS-180-4+FIPS-202',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'hash',
            parameterSetIdentifier: '512',
            nistQuantumSecurityLevel: 5,
          },
        },
        properties: [
          { name: 'syzygy:suite-classification', value: 'NSA_CNSA_2_0_APPROVED' },
          { name: 'syzygy:role', value: 'Dual-hash Merkle Sum Tree & Borosilicate Glass WORM sealing' },
        ],
      },
      {
        type: 'cryptographic-asset',
        name: 'SLH-DSA-SHAKE-256s',
        version: 'FIPS-205',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'signature',
            parameterSetIdentifier: 'SHAKE-256s',
            nistQuantumSecurityLevel: 5,
          },
        },
        properties: [
          {
            name: 'syzygy:suite-classification',
            value: 'NIST_FIPS_205_ORTHOGONAL_ARCHIVAL_NOT_CNSA_2_0',
          },
          { name: 'syzygy:signature-bytes', value: '29792' },
          {
            name: 'syzygy:role',
            value: 'Orthogonal hash-based defense-in-depth for 10s archival Merkle roots & FS-ISAC WORM vaults ONLY (never per-tx instant rail)',
          },
        ],
      },
      {
        type: 'cryptographic-asset',
        name: 'Goldilocks-FRI-STARK',
        version: 'p=2^64-2^32+1',
        cryptoProperties: {
          assetType: 'protocol',
          protocolProperties: {
            type: 'other',
            version: '64-query-FRI',
          },
        },
        properties: [
          { name: 'syzygy:suite-classification', value: 'POST_QUANTUM_HASH_BASED_ZK_PROOF' },
          { name: 'syzygy:verifier-sla-ms', value: '<4.7' },
          { name: 'syzygy:role', value: 'Zero-PII Proof-of-Solvency watermarks' },
        ],
      },
    ],
  };
}
