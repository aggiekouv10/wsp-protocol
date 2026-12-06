#!/usr/bin/env node
'use strict';

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const require = createRequire(import.meta.url);

const { WspSidecarManager, computeSpkiSha256Base64 } = require('./wsp-sidecar.js');
const { AdBlockEngine } = require('./adblock.js');
const { resolveInput, toDisplayUrl, parseBang } = require('./bangs.js');

let passed = 0;
let failed = 0;

async function check(name, fn) {
  try {
    await fn();
    console.log(`  [PASS] ${name}`);
    passed += 1;
  } catch (err) {
    console.error(`  [FAIL] ${name}: ${err && err.stack ? err.stack : err}`);
    failed += 1;
  }
}

async function main() {
  console.log('=== WSP Helium Browser Unit & Parity Verification Suite ===');

  await check('WspSidecarManager readLocalFallbackArtifact covers all 10 /api/* artifact routes', () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'wsp-browser-test-'));
    try {
      const resultsDir = path.join(tmpRoot, 'results');
      const resourcesDir = path.join(tmpRoot, 'resources');
      fs.mkdirSync(path.join(resultsDir, 'r1_paired'), { recursive: true });
      fs.mkdirSync(path.join(resultsDir, 'contention'), { recursive: true });
      fs.mkdirSync(resourcesDir, { recursive: true });

      const expectedRoutes = [
        ['/api/trillion-proof', 'trillion_scale_report.json'],
        ['/api/wsp-transport-vs-quic', 'wsp_transport_vs_quic.json'],
        ['/api/mega-proof', 'mega_verification_report.json'],
        ['/api/exponential-proof', 'exponential_proof.json'],
        ['/api/billion-proof', 'billion_scale_proof.json'],
        ['/api/benchmarks', path.join('r1_paired', 'benchmark_report.json')],
        ['/api/frontier', 'frontier_stress_report.json'],
        ['/api/contention', path.join('contention', 'benchmark_report.json')],
        ['/api/formal-verification', 'formal_verification_report.json'],
        ['/api/kms-chaos-stress', 'kms_chaos_stress_report.json'],
      ];

      for (const [route, relPath] of expectedRoutes) {
        const dest = path.join(resultsDir, relPath);
        fs.writeFileSync(dest, JSON.stringify({ route, ok: true }), 'utf8');
      }

      const mgr = new WspSidecarManager({
        isPackaged: false,
        repoRoot: tmpRoot,
        resourcesPath: resourcesDir,
        userDataDir: tmpRoot,
      });

      for (const [route] of expectedRoutes) {
        const res = mgr.readLocalFallbackArtifact(`${route}?cache_bust=1`);
        assert.ok(res && res.ok === true && res.status === 200, `missing fallback for ${route}`);
        assert.equal(res.source, 'local-artifact');
        assert.equal(res.data.route, route);
      }

      // Verify packaged resourcesPath fallback for formal & kms reports using exact real schemas
      fs.rmSync(path.join(resultsDir, 'formal_verification_report.json'));
      fs.rmSync(path.join(resultsDir, 'kms_chaos_stress_report.json'));
      fs.writeFileSync(
        path.join(resourcesDir, 'formal_verification_report.json'),
        JSON.stringify({
          all_passed: true,
          states_explored: 200000,
          counterexamples_found: 0,
          invariants_verified: [
            'I_nonce',
            'I_replay',
            'I_dedup',
            'I_kms',
            'I_pq_pcs',
            'I_epoch_cancel',
          ],
          mutants_caught: 6,
          mutants_tested: 6,
          negative_mutation_caught: true,
          elapsed_ms: 269.86,
        }),
        'utf8'
      );
      fs.writeFileSync(
        path.join(resourcesDir, 'kms_chaos_stress_report.json'),
        JSON.stringify({
          all_passed: true,
          total_wall_ms: 2854.99,
          exp_1_kms_rolling_rotation_chaos: {
            dropped_connections: 0,
            post_revocation_attacks_accepted: 0,
            double_executions: 0,
            requests_succeeded: 33,
          },
          exp_2_32_agent_swarm_and_fuzz: {
            jain_fairness_index_32_agents: 1.0,
            adversarial_fuzz_checks: 6000,
          },
          exp_3_scratch_reuse_benchmark: {
            supercodec_4kib: { speedup_x: 1.07 },
            cauchy_fec_k16_r4: { speedup_x: 1.07 },
            ai_token_batch_mdl: { speedup_x: 1.07 },
          },
        }),
        'utf8'
      );

      const fvRes = mgr.readLocalFallbackArtifact('/api/formal-verification');
      assert.equal(fvRes?.data?.all_passed, true);
      assert.equal(fvRes?.data?.states_explored, 200000);
      assert.equal(fvRes?.data?.invariants_verified?.length, 6);
      const kmRes = mgr.readLocalFallbackArtifact('/api/kms-chaos-stress');
      assert.equal(kmRes?.data?.all_passed, true);
      assert.equal(kmRes?.data?.exp_1_kms_rolling_rotation_chaos?.dropped_connections, 0);
      assert.equal(kmRes?.data?.exp_1_kms_rolling_rotation_chaos?.post_revocation_attacks_accepted, 0);
      assert.equal(kmRes?.data?.exp_3_scratch_reuse_benchmark?.supercodec_4kib?.speedup_x, 1.07);

      assert.equal(mgr.readLocalFallbackArtifact('/api/nonexistent'), null);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  await check('WspSidecarManager fetchWspApi input validation & SPKI pin fail-closed', async () => {
    const mgr = new WspSidecarManager({ repoRoot: path.resolve(__dirname, '..') });
    const badPath = await mgr.fetchWspApi('/etc/passwd', 'GET');
    assert.equal(badPath.ok, false);
    assert.equal(badPath.status, 400);

    const badMethod = await mgr.fetchWspApi('/api/state', 'TRACE');
    assert.equal(badMethod.ok, false);
    assert.equal(badMethod.status, 405);

    // Pin verification fails closed without pin and for non-loopback hosts
    assert.equal(mgr.verifyCertPin('example.com', 8446, null), false);
    mgr.spkiPin = crypto.createHash('sha256').update('dummy').digest('base64');
    mgr.tlsPort = 8446;
    assert.equal(mgr.verifyCertPin('example.com', 8446, null), false);
    assert.equal(mgr.verifyCertPin('127.0.0.1', 9999, null), false);
    assert.equal(computeSpkiSha256Base64(null), null);
  });

  await check('AdBlockEngine blocks trackers, strips UTM/fbclid, and exempts localhost', () => {
    const ab = new AdBlockEngine();
    assert.equal(ab.isEnabled(), true);

    const blk = ab.evaluateUrl('https://pixel.google-analytics.com/g/collect?v=2', 'xhr');
    assert.equal(blk.action, 'block');

    const mainAllowed = ab.evaluateUrl('https://doubleclick.net/', 'mainFrame');
    assert.equal(mainAllowed.action, 'allow');

    const beacon = ab.evaluateUrl('https://example.org/assets/gtm.js?id=1', 'script');
    assert.equal(beacon.action, 'block');

    const stripped = ab.evaluateUrl(
      'https://example.com/article?id=42&utm_source=x&fbclid=abc',
      'mainFrame'
    );
    assert.equal(stripped.action, 'redirect');
    assert.equal(stripped.redirectURL, 'https://example.com/article?id=42');

    const local = ab.evaluateUrl('https://127.0.0.1:8446/api/state?utm_source=test', 'xhr');
    assert.equal(local.action, 'allow');

    ab.setEnabled(false);
    assert.equal(ab.evaluateUrl('https://doubleclick.net/ad.js', 'script').action, 'allow');
    ab.setEnabled(true);
  });

  await check('Bangs & omnibox resolver routes internal pages, !bangs, bare hosts, and display URLs', () => {
    const internalUrls = {
      ntp: 'file:///ui/ntp.html',
      proof: 'file:///ui/proof.html',
      security: 'file:///ui/security.html',
      architecture: 'file:///ui/architecture.html',
      search: 'file:///ui/search.html',
    };
    const opts = { wspOrigin: 'https://127.0.0.1:8446', internalUrls };

    assert.equal(resolveInput('benchmarks', opts).internalPage, 'proof');
    assert.equal(resolveInput('!pq', opts).internalPage, 'security');
    assert.equal(resolveInput('!bench', opts).internalPage, 'proof');
    assert.equal(resolveInput('wsp.local', opts).url, 'https://127.0.0.1:8446/');
    assert.equal(resolveInput('!gh electron', opts).url, 'https://github.com/search?q=electron');
    assert.equal(parseBang('rust !rs')?.bang?.name, 'Rust crates.io');
    assert.equal(resolveInput('github.com/aggiekouv10', opts).url, 'https://github.com/aggiekouv10');
    assert.equal(resolveInput('127.0.0.1:8446/api/state', opts).url, 'https://127.0.0.1:8446/api/state');
    assert.equal(toDisplayUrl('file:///ui/proof.html', opts), 'benchmarks');
    assert.equal(toDisplayUrl('https://127.0.0.1:8446/api/state', opts), 'wsp.local/api/state');
  });

  await check('UI minifier --dry-run & security/proof HTML integration parity', () => {
    const out = execFileSync(
      process.execPath,
      [path.join(__dirname, 'scripts', 'minify-ui.mjs'), '--dry-run', '--json'],
      { encoding: 'utf8' }
    );
    const report = JSON.parse(out);
    assert.equal(report.mode, 'dry-run');
    assert.ok(report.jsBlocksChecked >= 7, `expected >=7 JS blocks checked, got ${report.jsBlocksChecked}`);
    assert.ok(report.totalAfterBytes < report.totalBeforeBytes);

    const securityHtml = fs.readFileSync(path.join(__dirname, 'ui', 'security.html'), 'utf8');
    const proofHtml = fs.readFileSync(path.join(__dirname, 'ui', 'proof.html'), 'utf8');
    for (const [name, html] of [['security.html', securityHtml], ['proof.html', proofHtml]]) {
      assert.ok(html.includes('/api/formal-verification'), `${name} missing /api/formal-verification`);
      assert.ok(html.includes('/api/kms-chaos-stress'), `${name} missing /api/kms-chaos-stress`);
      for (const field of [
        'all_passed',
        'states_explored',
        'counterexamples_found',
        'negative_mutation_caught',
        'exp_1_kms_rolling_rotation_chaos',
        'dropped_connections',
        'post_revocation_attacks_accepted',
        'double_executions',
        'requests_succeeded',
        'exp_2_32_agent_swarm_and_fuzz',
        'jain_fairness_index_32_agents',
      ]) {
        assert.ok(html.includes(field), `${name} missing real schema field ${field}`);
      }
    }
    for (const field of [
      'Array.isArray(formalData.invariants_verified)',
      'exp_3_scratch_reuse_benchmark',
      'supercodec_4kib',
      'cauchy_fec_k16_r4',
      'ai_token_batch_mdl',
      'speedup_x',
      'total_wall_ms',
      'adversarial_fuzz_checks',
    ]) {
      assert.ok(proofHtml.includes(field), `proof.html missing real schema field ${field}`);
    }
  });

  console.log(`\n=== Browser Suite Summary: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) process.exit(1);
}

main();
