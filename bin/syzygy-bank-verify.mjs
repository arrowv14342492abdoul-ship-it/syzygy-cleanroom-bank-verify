#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({ pkgSlug: 'cleanroom-bank-verify', starterSkuId: 'syz-clean-core-pro-mo', cliffSlug: 'eic-aml-genius-jan', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * CLI Binary: `syzygy-bank-verify` (`@syzygy-pqc/cleanroom-bank-verify@1.0.0`)
 * Exit Codes: 0 (PASS), 2 (FAIL), 3 (WARN), 64 (CLI_USAGE_ERROR).
 */

import fs from 'node:fs';
import {
  auditCleanroomBankBundle,
  RULES_CATALOG,
  runSelfTest,
} from '../src/index.mjs';

const BOOLEAN_FLAGS = new Set(['json', 'strict', 'quiet', 'help', 'version']);

function parseFlags(argv) {
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq >= 0) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (BOOLEAN_FLAGS.has(key) || !next || next.startsWith('--')) {
          flags[key] = true;
        } else {
          flags[key] = next;
          i += 1;
        }
      }
    }
  }
  return flags;
}

function main() {
  const [command, ...rest] = process.argv.slice(2);
  const flags = parseFlags(rest);

  if (!command || command === 'help' || command === '--help' || command === '-h') {
    console.log(
      [
        'syzygy-bank-verify (@syzygy-pqc/cleanroom-bank-verify@1.1.0 · Apache-2.0 · €0 Forever)',
        'Usage:',
        '  syzygy-bank-verify audit --bundle <path> [--pillar all|core|cutover|rails|custody|crisis] [--jurisdiction global|eu|us|uk|ch|ca|apac] [--sarif <out.sarif>] [--cbom <out.cdx.json>] [--json] [--strict] [--quiet]',
        '  syzygy-bank-verify selftest',
        '  syzygy-bank-verify rules [--json]',
        '  syzygy-bank-verify version',
      ].join('\n'),
    );
    process.exit(0);
  }

  if (command === 'version' || command === '--version') {
    console.log('@syzygy-pqc/cleanroom-bank-verify@1.1.0 (Apache-2.0 · €0 Forever · @noble/post-quantum)');
    process.exit(0);
  }

  if (command === 'rules') {
    if (flags.json) {
      console.log(JSON.stringify(RULES_CATALOG, null, 2));
    } else {
      for (const r of RULES_CATALOG) {
        console.log(`${r.id} [${r.pillar}/${r.studio}] (${r.severity}) — ${r.title}`);
      }
    }
    process.exit(0);
  }

  if (command === 'selftest') {
    const res = runSelfTest();
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.ok ? 0 : 2);
  }

  if (command === 'audit') {
    const bundlePath = flags.bundle;
    if (!bundlePath || typeof bundlePath !== 'string') {
      console.error('CLI_USAGE_ERROR: missing required --bundle <path>');
      process.exit(64);
    }
    let bundle;
    try {
      bundle = JSON.parse(fs.readFileSync(bundlePath, 'utf8'));
    } catch (err) {
      console.error(`CLI_USAGE_ERROR: unable to read JSON bundle "${bundlePath}": ${err.message}`);
      process.exit(64);
    }

    let report;
    try {
      report = auditCleanroomBankBundle(bundle, {
        pillar: flags.pillar || 'all',
        jurisdiction: flags.jurisdiction || 'global',
        strict: Boolean(flags.strict),
        bundlePath,
      });
    } catch (err) {
      console.error(`CLI_USAGE_ERROR: ${err.message}`);
      process.exit(64);
    }

    if (typeof flags.sarif === 'string') {
      fs.writeFileSync(flags.sarif, `${JSON.stringify(report.toSarif210(), null, 2)}\n`, 'utf8');
    }
    if (typeof flags.cbom === 'string') {
      fs.writeFileSync(
        flags.cbom,
        `${JSON.stringify(report.toCycloneDx16Cbom(), null, 2)}\n`,
        'utf8',
      );
    }

    const printable = {
      packageName: report.packageName,
      packageVersion: report.packageVersion,
      status: report.status,
      rulesEvaluated: report.rulesEvaluated,
      passed: report.passed,
      failed: report.failed,
      warned: report.warned,
      metrics: report.metrics,
      findings: report.findings,
    };
    console.log(JSON.stringify(printable, null, 2));

    if (report.status === 'PASS') process.exit(0);
    if (report.status === 'WARN') process.exit(3);
    process.exit(2);
  }

  console.error(`CLI_USAGE_ERROR: unknown subcommand "${command}"`);
  process.exit(64);
}

main();
