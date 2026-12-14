import { mkdtemp, rm } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { syncFindingStore } from './findings-store.js';
import type { BlackboxReport } from './report.js';

const cliPath = fileURLToPath(new URL('./cli.js', import.meta.url));
const report: BlackboxReport = {
  schemaVersion: '1.0',
  target: 'https://example.com/',
  generatedAt: '2026-12-15T00:00:00.000Z',
  summary: { pagesVisited: 1, requestFailures: 0, observations: 1, endpointReferences: 0, parameterNames: 0, aiHypotheses: 0, sitemapDiscovered: 0, robotsHints: 0 },
  parameterInventory: [],
  findings: [{
    id: 'missing-csp', title: 'Content-Security-Policy header is missing', severity: 'medium',
    evidence: 'No CSP header was observed.', recommendation: 'Deploy a restrictive CSP.',
    url: 'https://example.com/', status: 'observed',
  }],
  pages: [], failures: [], sitemapUrls: [], robotsDisallowedPaths: [],
};

describe('Blackbox findings CLI', () => {
  it('lists and updates a finding through the public CLI entry point', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'blackbox-cli-'));
    const storePath = path.join(directory, 'findings.json');
    try {
      const seeded = await syncFindingStore(storePath, report, '2026-12-15T01:00:00.000Z');
      const id = seeded.store.findings[0]!.id;
      const update = spawnSync(process.execPath, [
        cliPath, 'findings', 'set', '--store', storePath, '--id', id,
        '--status', 'confirmed', '--note', 'Confirmed during authorized manual review.',
      ], { encoding: 'utf8' });
      assert.equal(update.status, 0, update.stderr);
      assert.match(update.stdout, /Updated finding/);

      const listing = spawnSync(process.execPath, [
        cliPath, 'findings', 'list', '--store', storePath,
      ], { encoding: 'utf8' });
      assert.equal(listing.status, 0, listing.stderr);
      const parsed = JSON.parse(listing.stdout) as { findings: Array<{ status: string; dispositionNote?: string }> };
      assert.equal(parsed.findings[0]?.status, 'confirmed');
      assert.equal(parsed.findings[0]?.dispositionNote, 'Confirmed during authorized manual review.');
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('rejects unknown finding dispositions', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'blackbox-cli-'));
    const storePath = path.join(directory, 'findings.json');
    try {
      const seeded = await syncFindingStore(storePath, report);
      const id = seeded.store.findings[0]!.id;
      const result = spawnSync(process.execPath, [
        cliPath, 'findings', 'set', '--store', storePath, '--id', id,
        '--status', 'exploited', '--note', 'invalid',
      ], { encoding: 'utf8' });
      assert.notEqual(result.status, 0);
      assert.match(result.stderr, /Unsupported finding disposition/);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
});
