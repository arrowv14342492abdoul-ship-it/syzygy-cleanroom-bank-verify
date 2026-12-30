/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * OASIS SARIF 2.1.0 Formatter for @syzygy-pqc/cleanroom-bank-verify v1.1.0.
 * Compliant with OASIS SARIF 2.1.0 §3.20.14 (`executionSuccessful: true` on completed scans
 * regardless of policy findings).
 */

import { RULES_CATALOG } from '../rules/catalog.mjs';

const RULE_INDEX_BY_ID = Object.fromEntries(RULES_CATALOG.map((r, i) => [r.id, i]));

export function formatSarif210(auditResult, bundlePath = 'cleanroom-bank-bundle.json') {
  const findings = Array.isArray(auditResult?.findings) ? auditResult.findings : [];
  const results = findings
    .filter((f) => f.status !== 'PASS')
    .map((f) => ({
      ruleId: f.ruleId,
      ruleIndex: RULE_INDEX_BY_ID[f.ruleId] ?? 0,
      level: f.status === 'WARN' ? 'warning' : 'error',
      message: {
        text: `[${f.pillar}/${f.studio}] ${f.message} (${f.citation})`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: bundlePath },
          },
        },
      ],
      properties: {
        severity: f.severity,
        pillar: f.pillar,
        studio: f.studio,
        citation: f.citation,
      },
    }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: '@syzygy-pqc/cleanroom-bank-verify',
            version: '1.1.0',
            informationUri:
              'https://github.com/arrowv14342492abdoul-ship-it/syzygy-cleanroom-bank-verify',
            rules: RULES_CATALOG.map((r) => ({
              id: r.id,
              name: r.title.replace(/[^A-Za-z0-9]/g, ''),
              shortDescription: { text: r.title },
              fullDescription: { text: `${r.title} (${r.citation})` },
              defaultConfiguration: {
                level: r.severity === 'MEDIUM' ? 'warning' : 'error',
              },
              properties: {
                pillar: r.pillar,
                studio: r.studio,
                severity: r.severity,
                citation: r.citation,
              },
            })),
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            properties: {
              auditStatus: auditResult?.status ?? 'FAIL',
              rulesEvaluated: auditResult?.rulesEvaluated ?? 0,
              passed: auditResult?.passed ?? 0,
              failed: auditResult?.failed ?? 0,
            },
          },
        ],
        results,
      },
    ],
  };
}
