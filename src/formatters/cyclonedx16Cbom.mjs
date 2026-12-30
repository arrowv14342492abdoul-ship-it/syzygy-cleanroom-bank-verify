/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Dynamic OWASP CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) Formatter.
 * Strictly driven by audited bundle cryptographic declarations (NEVER emits hardcoded fake
 * PQC algorithms on empty `{}` or classical/RSA bundles!) and strictly conforms to
 * CycloneDX 1.6 `algorithmProperties.cryptoFunctions` enum + verified NIST CSOR OIDs.
 */

import crypto from 'node:crypto';
import {
  CNSA_2_0_APPROVED_ALGORITHMS,
  ORTHOGONAL_FIPS_205_ARCHIVAL_ALGORITHMS,
} from '../crypto/twoTierPqcVerify.mjs';

const ALGORITHM_METADATA = Object.freeze({
  'ML-KEM-1024': {
    version: 'FIPS-203',
    oid: '2.16.840.1.101.3.4.4.3',
    primitive: 'kem',
    parameterSetIdentifier: '1024',
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    cryptoFunctions: ['encapsulate', 'decapsulate', 'keygen'],
  },
  'ML-DSA-87': {
    version: 'FIPS-204',
    oid: '2.16.840.1.101.3.4.3.19',
    primitive: 'signature',
    parameterSetIdentifier: '87',
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    cryptoFunctions: ['sign', 'verify', 'keygen'],
  },
  'SLH-DSA-SHAKE-256s': {
    version: 'FIPS-205',
    oid: '2.16.840.1.101.3.4.3.30',
    primitive: 'signature',
    parameterSetIdentifier: 'SHAKE-256s',
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    cryptoFunctions: ['sign', 'verify', 'keygen'],
  },
  'SLH-DSA-SHA2-256s': {
    version: 'FIPS-205',
    oid: '2.16.840.1.101.3.4.3.24',
    primitive: 'signature',
    parameterSetIdentifier: 'SHA2-256s',
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    cryptoFunctions: ['sign', 'verify', 'keygen'],
  },
  'SLH-DSA-256s': {
    version: 'FIPS-205',
    oid: '2.16.840.1.101.3.4.3.30',
    primitive: 'signature',
    parameterSetIdentifier: 'SHAKE-256s',
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    cryptoFunctions: ['sign', 'verify', 'keygen'],
  },
  'AES-256-GCM': {
    version: 'NIST-SP-800-38D',
    oid: '2.16.840.1.101.3.4.1.46',
    primitive: 'ae',
    parameterSetIdentifier: '256',
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    cryptoFunctions: ['encrypt', 'decrypt'],
  },
  'SHA-512': {
    version: 'FIPS-180-4',
    oid: '2.16.840.1.101.3.4.2.3',
    primitive: 'hash',
    parameterSetIdentifier: '512',
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    cryptoFunctions: ['digest'],
  },
  'SHA3-512': {
    version: 'FIPS-202',
    oid: '2.16.840.1.101.3.4.2.10',
    primitive: 'hash',
    parameterSetIdentifier: '512',
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    cryptoFunctions: ['digest'],
  },
  'SHA-384': {
    version: 'FIPS-180-4',
    oid: '2.16.840.1.101.3.4.2.2',
    primitive: 'hash',
    parameterSetIdentifier: '384',
    classicalSecurityLevel: 192,
    nistQuantumSecurityLevel: 3,
    cryptoFunctions: ['digest'],
  },
});

function buildComponentForAlgorithm(entry, index) {
  const name = String(entry?.name || '').trim();
  if (!name) return null;
  const known = ALGORITHM_METADATA[name];
  const rawClass = String(entry?.classification || 'UNCLASSIFIED');
  let suiteClassification = rawClass;
  if (ORTHOGONAL_FIPS_205_ARCHIVAL_ALGORITHMS.has(name)) {
    suiteClassification =
      rawClass === 'NSA_CNSA_2_0' || rawClass === 'NSA_CNSA_2_0_APPROVED'
        ? 'MISCLASSIFIED_CNSA_2_0_VIOLATION'
        : 'NIST_FIPS_205_ORTHOGONAL_ARCHIVAL_NOT_CNSA_2_0';
  } else if (CNSA_2_0_APPROVED_ALGORITHMS.has(name)) {
    suiteClassification =
      rawClass === 'NSA_CNSA_2_0' || rawClass === 'NSA_CNSA_2_0_APPROVED'
        ? 'NSA_CNSA_2_0_APPROVED'
        : rawClass;
  }

  const isWeakClassical = /^(RSA|ECDSA|ED25519|MD5|SHA-?1|3DES|DES|SECP256K1)/i.test(name);
  const bomRef = `cbom:${index}:${name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;

  return {
    type: 'cryptographic-asset',
    'bom-ref': bomRef,
    name,
    version: known?.version || 'DECLARED',
    cryptoProperties: {
      assetType: 'algorithm',
      ...(known?.oid ? { oid: known.oid } : {}),
      algorithmProperties: {
        primitive: known?.primitive || (isWeakClassical ? 'pke' : 'other'),
        ...(known?.parameterSetIdentifier ? { parameterSetIdentifier: known.parameterSetIdentifier } : {}),
        classicalSecurityLevel: known?.classicalSecurityLevel ?? (isWeakClassical ? 80 : 0),
        nistQuantumSecurityLevel: known?.nistQuantumSecurityLevel ?? 0,
        cryptoFunctions: known?.cryptoFunctions || (isWeakClassical ? ['sign', 'encrypt'] : ['other']),
      },
    },
    properties: [
      { name: 'syzygy:suite-classification', value: suiteClassification },
      { name: 'syzygy:quantum-posture', value: known && !isWeakClassical ? 'QUANTUM_SAFE' : 'VULNERABLE_OR_UNVERIFIED' },
    ],
  };
}

export function formatCycloneDx16Cbom(auditResult, bundle = null) {
  const serialUuid = crypto.randomUUID();
  const declaredAlgos = Array.isArray(bundle?.custody?.algorithms)
    ? bundle.custody.algorithms
    : Array.isArray(auditResult?.auditedAlgorithms)
      ? auditResult.auditedAlgorithms
      : [];

  const components = [];
  for (let i = 0; i < declaredAlgos.length; i += 1) {
    const comp = buildComponentForAlgorithm(declaredAlgos[i], i);
    if (comp) components.push(comp);
  }

  // Include Goldilocks FRI STARK protocol ONLY if present and valid in audited bundle
  const zk = bundle?.core?.zkSolvency;
  if (zk && String(zk.fieldPrime) === '18446744069414584321' && Number(zk.friQueries) >= 64) {
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': 'cbom:protocol:goldilocks-fri-stark',
      name: 'Goldilocks-FRI-STARK',
      version: 'p=2^64-2^32+1',
      cryptoProperties: {
        assetType: 'protocol',
        protocolProperties: {
          type: 'other',
          version: `${Number(zk.friQueries)}-query-FRI`,
        },
      },
      properties: [
        { name: 'syzygy:suite-classification', value: 'POST_QUANTUM_HASH_BASED_ZK_PROOF' },
        { name: 'syzygy:verifier-sla-ms', value: String(zk.verifyMs) },
      ],
    });
  }

  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${serialUuid}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      component: {
        type: 'application',
        name: '@syzygy-pqc/cleanroom-bank-verify',
        version: '1.1.0',
        licenses: [{ license: { id: 'Apache-2.0' } }],
        description:
          'Dynamic Sovereign Clean-Room Banking CBOM derived strictly from audited bundle cryptographic declarations.',
      },
      properties: [
        { name: 'syzygy:audit-status', value: String(auditResult?.status ?? 'FAIL') },
        { name: 'syzygy:declared-algorithms-count', value: String(declaredAlgos.length) },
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
    components,
  };
}
