import { chmod, mkdir, mkdtemp, rm, stat, symlink, writeFile } from 'node:fs/promises';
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

describe('Blackbox assessment CLI input safety', () => {
  it('documents the optional read-only transaction suite input', () => {
    const result = spawnSync(process.execPath, [cliPath, '--help'], { encoding: 'utf8' });
    assert.equal(result.status, 0);
    assert.match(result.stdout, /--transactions-file/);
    assert.match(result.stdout, /GET, HEAD, and OPTIONS/);
  });

  it('rejects total crawl duration values above the hard maximum', () => {
    const result = spawnSync(process.execPath, [
      cliPath,
      '--url', 'https://example.com/',
      '--scope', './missing-scope.json',
      '--confirm-authorized',
      '--max-duration-ms', '900001',
    ], { encoding: 'utf8' });

    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /Invalid value for --max-duration-ms/);
    assert.doesNotMatch(result.stderr, /missing-scope/);
  });

  it('validates target scope before opening credential files', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'blackbox-scope-first-'));
    const scopePath = path.join(directory, 'scope.json');
    const missingHeadersPath = path.join(directory, 'missing-headers.json');
    try {
      await writeFile(scopePath, JSON.stringify({
        allowedHosts: ['other.example.com'],
        allowedPorts: [443],
      }), { mode: 0o600 });
      const result = spawnSync(process.execPath, [
        cliPath,
        '--url', 'https://example.com/',
        '--scope', scopePath,
        '--confirm-authorized',
        '--headers-file', missingHeadersPath,
      ], { encoding: 'utf8' });

      assert.notEqual(result.status, 0);
      assert.match(result.stderr, /Target rejected by scope policy/);
      assert.doesNotMatch(result.stderr, /ENOENT/);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('rejects symlinked authentication header files', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'blackbox-header-link-'));
    const scopePath = path.join(directory, 'scope.json');
    const realHeadersPath = path.join(directory, 'headers.json');
    const linkedHeadersPath = path.join(directory, 'headers-link.json');
    try {
      await writeFile(scopePath, JSON.stringify({
        allowedHosts: ['example.com'],
        allowedPorts: [443],
      }), { mode: 0o600 });
      await writeFile(realHeadersPath, JSON.stringify({ Authorization: 'Bearer test' }), { mode: 0o600 });
      if (process.platform !== 'win32') await chmod(realHeadersPath, 0o600);
      await symlink(realHeadersPath, linkedHeadersPath);

      const result = spawnSync(process.execPath, [
        cliPath,
        '--url', 'https://example.com/',
        '--scope', scopePath,
        '--confirm-authorized',
        '--headers-file', linkedHeadersPath,
      ], { encoding: 'utf8' });

      assert.notEqual(result.status, 0);
      assert.match(result.stderr, /Headers file must be a regular, non-symlink file/);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
  it('rejects scope files beneath symlinked parent directories', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'blackbox-input-parent-link-'));
    const realDirectory = path.join(directory, 'real');
    const nestedDirectory = path.join(realDirectory, 'nested');
    const linkedDirectory = path.join(directory, 'linked');
    const realScopePath = path.join(nestedDirectory, 'scope.json');
    const linkedScopePath = path.join(linkedDirectory, 'nested', 'scope.json');
    try {
      await mkdir(nestedDirectory, { recursive: true });
      await writeFile(realScopePath, JSON.stringify({
        allowedHosts: ['example.com'],
        allowedPorts: [443],
      }), { mode: 0o600 });
      await symlink(realDirectory, linkedDirectory, 'dir');

      const result = spawnSync(process.execPath, [
        cliPath,
        '--url', 'https://example.com/',
        '--scope', linkedScopePath,
        '--confirm-authorized',
      ], { encoding: 'utf8' });

      assert.notEqual(result.status, 0);
      assert.match(result.stderr, /Scope file parent path must contain only real directories/);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
  it('reuses an existing report directory and restricts its permissions', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'blackbox-output-reuse-'));
    const scopePath = path.join(directory, 'scope.json');
    const outputPath = path.join(directory, 'reports');
    try {
      await writeFile(scopePath, JSON.stringify({
        allowedHosts: ['example.com'],
        allowedPorts: [443],
      }), { mode: 0o600 });
      await mkdir(outputPath, { mode: 0o755 });

      const result = spawnSync(process.execPath, [
        cliPath,
        '--url', 'https://example.com/logout',
        '--scope', scopePath,
        '--confirm-authorized',
        '--out', outputPath,
      ], { encoding: 'utf8' });

      assert.notEqual(result.status, 0);
      assert.match(result.stderr, /state-changing starting URL/);
      if (process.platform !== 'win32') {
        assert.equal((await stat(outputPath)).mode & 0o777, 0o700);
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('rejects report output paths beneath symlinked parent directories before crawling', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'blackbox-output-parent-link-'));
    const realDirectory = path.join(directory, 'real');
    const nestedDirectory = path.join(realDirectory, 'nested');
    const linkedDirectory = path.join(directory, 'linked');
    const scopePath = path.join(directory, 'scope.json');
    const outputPath = path.join(linkedDirectory, 'nested', 'reports');
    try {
      await mkdir(nestedDirectory, { recursive: true });
      await writeFile(scopePath, JSON.stringify({
        allowedHosts: ['example.com'],
        allowedPorts: [443],
      }), { mode: 0o600 });
      await symlink(realDirectory, linkedDirectory, 'dir');

      const result = spawnSync(process.execPath, [
        cliPath,
        '--url', 'https://example.com/',
        '--scope', scopePath,
        '--confirm-authorized',
        '--out', outputPath,
      ], { encoding: 'utf8' });

      assert.notEqual(result.status, 0);
      assert.match(result.stderr, /Report output parent path must contain only real directories/);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
});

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
