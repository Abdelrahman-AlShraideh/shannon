import { chmod, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  FindingStoreError,
  loadFindingStore,
  setFindingDisposition,
  syncFindingStore,
} from './findings-store.js';
import type { BlackboxReport } from './report.js';

const report: BlackboxReport = {
  schemaVersion: '1.0',
  target: 'https://example.com/',
  generatedAt: '2026-12-15T00:00:00.000Z',
  summary: { pagesVisited: 1, requestFailures: 0, observations: 1, endpointReferences: 0, parameterNames: 0, aiHypotheses: 1, sitemapDiscovered: 0, robotsHints: 0 },
  findings: [{
    id: 'missing-csp', title: 'Content-Security-Policy header is missing', severity: 'medium',
    evidence: 'No CSP header was observed.', recommendation: 'Deploy a restrictive CSP.',
    url: 'https://example.com/', status: 'observed',
  }],
  pages: [], failures: [], parameterInventory: [], sitemapUrls: [], robotsDisallowedPaths: [],
  aiTriage: {
    model: 'test-model',
    hypotheses: [{
      id: 'ai-hypothesis-1', title: 'Unverified lead', category: 'configuration',
      severity: 'low', confidence: 'low', rationale: 'Metadata-only hypothesis.',
      evidenceUrls: ['https://example.com/'], safeVerification: 'Review manually.', status: 'hypothesis',
    }],
  },
};

describe('Finding store', () => {
  it('imports deterministic observations and excludes AI hypotheses', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'blackbox-findings-'));
    const storePath = path.join(directory, 'findings.json');
    try {
      const result = await syncFindingStore(storePath, report, '2026-12-15T01:00:00.000Z');
      assert.equal(result.added, 1);
      assert.equal(result.store.findings.length, 1);
      assert.equal(result.store.findings[0]?.status, 'observed');
      assert.ok(!JSON.stringify(result.store).includes('Unverified lead'));
      assert.deepEqual(await loadFindingStore(storePath), result.store);
      assert.ok((await readFile(storePath, 'utf8')).length > 0);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('preserves analyst disposition and notes across repeated scans', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'blackbox-findings-'));
    const storePath = path.join(directory, 'findings.json');
    try {
      const first = await syncFindingStore(storePath, report, '2026-12-15T01:00:00.000Z');
      const id = first.store.findings[0]!.id;
      await setFindingDisposition(storePath, id, 'confirmed', 'Confirmed during an authorized manual review.', '2026-12-15T02:00:00.000Z');
      const second = await syncFindingStore(storePath, {
        ...report, generatedAt: '2026-12-16T01:00:00.000Z',
        findings: [{ ...report.findings[0]!, evidence: 'The same observation remains present.' }],
      }, '2026-12-16T01:00:00.000Z');
      assert.equal(second.added, 0);
      assert.equal(second.refreshed, 1);
      assert.equal(second.store.findings[0]?.status, 'confirmed');
      assert.equal(second.store.findings[0]?.dispositionNote, 'Confirmed during an authorized manual review.');
      assert.equal(second.store.findings[0]?.firstSeenAt, '2026-12-15T01:00:00.000Z');
      assert.equal(second.store.findings[0]?.lastSeenAt, '2026-12-16T01:00:00.000Z');
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('redacts sensitive query values before persisting target and finding URLs', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'blackbox-findings-'));
    const storePath = path.join(directory, 'findings.json');
    try {
      const sensitiveReport: BlackboxReport = {
        ...report,
        target: 'https://example.com/reset/target-secret?access_token=target-secret',
        findings: [{
          ...report.findings[0]!,
          url: 'https://example.com/reset/finding-secret?api_key=finding-secret&view=profile',
          evidence: 'Observed at https://example.com/search?q=private-data&csrf=csrf-secret; csrf=inline-secret; Authorization: Bearer header-secret',
        }],
      };
      const result = await syncFindingStore(storePath, sensitiveReport);
      const serialized = JSON.stringify(result.store);
      assert.ok(!serialized.includes('target-secret'));
      assert.ok(!serialized.includes('finding-secret'));
      assert.ok(!serialized.includes('profile'));
      assert.ok(!serialized.includes('private-data'));
      assert.ok(!serialized.includes('csrf-secret'));
      assert.ok(!serialized.includes('inline-secret'));
      assert.ok(!serialized.includes('header-secret'));
      assert.ok(!serialized.includes('/reset/target-secret'));
      assert.ok(!serialized.includes('/reset/finding-secret'));
      assert.ok(serialized.includes('[REDACTED]'));
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('requires analyst notes for non-observed dispositions', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'blackbox-findings-'));
    const storePath = path.join(directory, 'findings.json');
    try {
      const first = await syncFindingStore(storePath, report);
      await assert.rejects(setFindingDisposition(storePath, first.store.findings[0]!.id, 'confirmed', '   '), FindingStoreError);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('rejects broadly permissioned and oversized finding stores', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'blackbox-findings-permissions-'));
    const storePath = path.join(directory, 'findings.json');
    const oversizedPath = path.join(directory, 'oversized.json');
    try {
      await writeFile(storePath, JSON.stringify({
        schemaVersion: 1,
        updatedAt: new Date().toISOString(),
        findings: [],
      }), { mode: 0o600 });
      if (process.platform !== 'win32') {
        await chmod(storePath, 0o644);
        await assert.rejects(loadFindingStore(storePath), /permissions are too broad/);
        await chmod(storePath, 0o600);
      }
      await writeFile(oversizedPath, 'x'.repeat(10 * 1024 * 1024 + 1), { mode: 0o600 });
      await assert.rejects(loadFindingStore(oversizedPath), /10 MB safety limit/);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('rejects symlinked ancestors of the finding store directory', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'blackbox-findings-parent-link-'));
    const realDirectory = path.join(directory, 'real');
    const nestedDirectory = path.join(realDirectory, 'nested');
    const linkedDirectory = path.join(directory, 'linked');
    const storePath = path.join(linkedDirectory, 'nested', 'findings.json');
    try {
      await mkdir(nestedDirectory, { recursive: true });
      await symlink(realDirectory, linkedDirectory, 'dir');
      await assert.rejects(loadFindingStore(storePath), FindingStoreError);
      await assert.rejects(syncFindingStore(storePath, report), FindingStoreError);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('rejects malformed stores and symlink paths', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'blackbox-findings-'));
    const storePath = path.join(directory, 'findings.json');
    const linkPath = path.join(directory, 'findings-link.json');
    const otherPath = path.join(directory, 'other.json');
    try {
      await writeFile(storePath, '{not-json', { mode: 0o600 });
      await assert.rejects(loadFindingStore(storePath), FindingStoreError);
      await writeFile(otherPath, JSON.stringify({ schemaVersion: 1, updatedAt: new Date().toISOString(), findings: [] }));
      await symlink(otherPath, linkPath);
      await assert.rejects(loadFindingStore(linkPath), FindingStoreError);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
});
