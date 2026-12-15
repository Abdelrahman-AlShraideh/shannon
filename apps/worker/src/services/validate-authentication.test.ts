import { chmod, mkdir, mkdtemp, rm, stat, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import type { ActivityLogger } from '../types/activity-logger.js';
import { restrictSavedAuthStatePermissions, runWithRestrictedSavedAuthState, verifySavedAuthState } from './validate-authentication.js';

const logger = { info: () => undefined } as unknown as ActivityLogger;
const validState = JSON.stringify({
  cookies: [{ name: 'session', value: 'test-session', domain: 'example.com', path: '/', expires: -1, secure: true }],
  origins: [{ origin: 'https://example.com', localStorage: [] }],
});

describe('Playwright authentication state verification', () => {
  it('restricts session files even when authentication validation will fail', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'auth-state-failed-login-'));
    const statePath = path.join(directory, 'auth-state.json');
    try {
      await writeFile(statePath, validState, { mode: 0o644 });
      if (process.platform !== 'win32') await chmod(directory, 0o755);
      assert.equal(await restrictSavedAuthStatePermissions(statePath), true);
      if (process.platform !== 'win32') {
        assert.equal((await stat(statePath)).mode & 0o777, 0o600);
        assert.equal((await stat(directory)).mode & 0o777, 0o700);
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('restricts session files when browser automation throws', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'auth-state-thrown-login-'));
    const statePath = path.join(directory, 'auth-state.json');
    try {
      await writeFile(statePath, validState, { mode: 0o644 });
      await assert.rejects(
        runWithRestrictedSavedAuthState(statePath, async () => {
          throw new Error('simulated browser executor failure');
        }),
        /simulated browser executor failure/,
      );
      if (process.platform !== 'win32') {
        assert.equal((await stat(statePath)).mode & 0o777, 0o600);
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('does not follow symlinks while restricting session file permissions', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'auth-state-failed-link-'));
    const statePath = path.join(directory, 'auth-state.json');
    const linkPath = path.join(directory, 'auth-state-link.json');
    try {
      await writeFile(statePath, validState, { mode: 0o644 });
      await symlink(statePath, linkPath);
      assert.equal(await restrictSavedAuthStatePermissions(linkPath), false);
      if (process.platform !== 'win32') {
        assert.equal((await stat(statePath)).mode & 0o777, 0o644);
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('rejects symlinked parent directories for authentication state', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'auth-state-parent-link-'));
    const realDirectory = path.join(directory, 'real');
    const linkedDirectory = path.join(directory, 'linked');
    const realNestedDirectory = path.join(realDirectory, 'nested');
    const realStatePath = path.join(realNestedDirectory, 'auth-state.json');
    const linkedStatePath = path.join(linkedDirectory, 'nested', 'auth-state.json');
    try {
      await mkdir(realNestedDirectory, { recursive: true });
      await writeFile(realStatePath, validState, { mode: 0o644 });
      await symlink(realDirectory, linkedDirectory, 'dir');

      assert.equal(await restrictSavedAuthStatePermissions(linkedStatePath), false);
      assert.equal((await verifySavedAuthState(linkedStatePath, logger)).ok, false);
      if (process.platform !== 'win32') {
        assert.equal((await stat(realStatePath)).mode & 0o777, 0o644);
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('opens a regular state file without following symlinks and makes it private', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'auth-state-'));
    const statePath = path.join(directory, 'auth-state.json');
    try {
      await writeFile(statePath, validState, { mode: 0o644 });
      const result = await verifySavedAuthState(statePath, logger);

      assert.equal(result.ok, true);
      if (process.platform !== 'win32') {
        assert.equal((await stat(statePath)).mode & 0o777, 0o600);
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('rejects symlinked state files', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'auth-state-link-'));
    const statePath = path.join(directory, 'auth-state.json');
    const linkPath = path.join(directory, 'auth-state-link.json');
    try {
      await writeFile(statePath, validState, { mode: 0o600 });
      await symlink(statePath, linkPath);
      const result = await verifySavedAuthState(linkPath, logger);
      assert.equal(result.ok, false);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('rejects oversized, malformed, and incomplete storage states without exposing contents', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'auth-state-invalid-'));
    const oversizedPath = path.join(directory, 'oversized.json');
    const malformedPath = path.join(directory, 'malformed.json');
    const incompletePath = path.join(directory, 'incomplete.json');
    try {
      await writeFile(oversizedPath, 'x'.repeat(1_000_001), { mode: 0o600 });
      await writeFile(malformedPath, '{"private-secret":', { mode: 0o600 });
      await writeFile(incompletePath, JSON.stringify({ cookies: [] }), { mode: 0o600 });

      const oversized = await verifySavedAuthState(oversizedPath, logger);
      const malformed = await verifySavedAuthState(malformedPath, logger);
      const incomplete = await verifySavedAuthState(incompletePath, logger);

      assert.equal(oversized.ok, false);
      assert.equal(malformed.ok, false);
      assert.equal(incomplete.ok, false);
      assert.ok(!JSON.stringify([oversized, malformed, incomplete]).includes('private-secret'));
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
});
