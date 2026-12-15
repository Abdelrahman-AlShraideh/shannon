import { mkdtemp, mkdir, rm, chmod, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { loadPlaywrightCookies, parsePlaywrightLocalStorageInventory, parsePlaywrightStorageState } from './playwright-storage-state.js';

describe('Playwright storage-state cookie parsing', () => {
  it('inventories only same-origin localStorage key names and never returns values', () => {
    const inventory = parsePlaywrightLocalStorageInventory({
      cookies: [],
      origins: [
        {
          origin: 'https://example.com',
          localStorage: [
            { name: 'theme', value: 'dark-private-value' },
            { name: 'locale', value: 'en' },
            { name: 'access_token', value: 'must-never-appear' },
            { name: 'sessionId', value: 'must-never-appear-either' },
          ],
        },
        {
          origin: 'https://other.example',
          localStorage: [{ name: 'other-origin-key', value: 'cross-origin-value' }],
        },
      ],
    }, 'https://example.com/path');

    assert.deepEqual(inventory, {
      origin: 'https://example.com',
      keyCount: 2,
      keys: ['locale', 'theme'],
    });
    assert.doesNotMatch(JSON.stringify(inventory), /dark-private-value|must-never-appear|cross-origin-value/);
  });

  it('rejects malformed or excessive localStorage origin inventories', () => {
    assert.throws(
      () => parsePlaywrightLocalStorageInventory({ origins: new Array(101).fill({}) }, 'https://example.com'),
      /at most 100/,
    );
    assert.throws(
      () => parsePlaywrightLocalStorageInventory({ origins: [{ origin: 'https://example.com', localStorage: new Array(1001).fill({}) }] }, 'https://example.com'),
      /exceeds 1000/,
    );
  });

  it('keeps cookie metadata and ignores localStorage origins', () => {
    const cookies = parsePlaywrightStorageState({
      cookies: [{
        name: 'session',
        value: 'test-session',
        domain: '.example.com',
        path: '/',
        expires: -1,
        secure: true,
        httpOnly: true,
        sameSite: 'Lax',
      }, {
        name: 'partitioned-session',
        value: 'partitioned-value',
        domain: '.example.com',
        path: '/',
        expires: -1,
        secure: true,
        partitionKey: 'https://example.com',
      }],
      origins: [{ origin: 'https://example.com', localStorage: [{ name: 'token', value: 'ignored' }] }],
    });

    assert.deepEqual(cookies, [{
      name: 'session',
      value: 'test-session',
      domain: '.example.com',
      path: '/',
      expires: -1,
      secure: true,
    }]);
  });

  it('rejects malformed or oversized cookie collections', () => {
    assert.throws(() => parsePlaywrightStorageState({ cookies: [{}] }), /invalid shape/);
    assert.throws(() => parsePlaywrightStorageState({ cookies: Array(1001).fill({}) }), /at most 1000/);
    assert.throws(() => parsePlaywrightStorageState([]), /cookies array/);
  });

  it('rejects symlinked ancestor directories for storage-state files', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'playwright-state-parent-link-'));
    const realDirectory = path.join(directory, 'real');
    const nestedDirectory = path.join(realDirectory, 'nested');
    const linkedDirectory = path.join(directory, 'linked');
    const realFile = path.join(nestedDirectory, 'state.json');
    const linkedFile = path.join(linkedDirectory, 'nested', 'state.json');
    try {
      await mkdir(nestedDirectory, { recursive: true });
      await writeFile(realFile, JSON.stringify({ cookies: [] }), { mode: 0o600 });
      await symlink(realDirectory, linkedDirectory, 'dir');
      await assert.rejects(loadPlaywrightCookies(linkedFile), /parent path/);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('loads only private regular files and rejects symlinks', async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), 'playwright-state-'));
    const filePath = path.join(directory, 'state.json');
    const linkPath = path.join(directory, 'link.json');
    try {
      await writeFile(filePath, JSON.stringify({ cookies: [] }), { mode: 0o600 });
      if (process.platform !== 'win32') await chmod(filePath, 0o600);
      assert.deepEqual(await loadPlaywrightCookies(filePath), []);

      if (process.platform !== 'win32') {
        await chmod(filePath, 0o644);
        await assert.rejects(loadPlaywrightCookies(filePath), /permissions are too broad/);
        await chmod(filePath, 0o600);
      }

      const oversizedPath = path.join(directory, 'oversized.json');
      await writeFile(oversizedPath, 'x'.repeat(1_000_001), { mode: 0o600 });
      await assert.rejects(loadPlaywrightCookies(oversizedPath), /no larger than 1 MB/);

      await symlink(filePath, linkPath);
      await assert.rejects(loadPlaywrightCookies(linkPath), /regular file/);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
});
