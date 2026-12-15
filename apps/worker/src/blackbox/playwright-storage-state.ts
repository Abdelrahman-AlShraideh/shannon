import { constants } from 'node:fs';
import { lstat, open, type FileHandle } from 'node:fs/promises';
import path from 'node:path';

import type { SafeHttpCookie } from './safe-http-client.js';

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** Parse only the cookie portion of Playwright storageState; localStorage is intentionally ignored. */
export function parsePlaywrightStorageState(value: unknown): SafeHttpCookie[] {
  if (!isRecord(value) || !Array.isArray(value.cookies) || value.cookies.length > 1000) {
    throw new Error('Playwright storage state must contain a cookies array with at most 1000 entries.');
  }

  return value.cookies.flatMap((raw, index) => {
    if (
      !isRecord(raw) ||
      typeof raw.name !== 'string' ||
      typeof raw.value !== 'string' ||
      typeof raw.domain !== 'string' ||
      typeof raw.path !== 'string' ||
      typeof raw.expires !== 'number' ||
      typeof raw.secure !== 'boolean'
    ) {
      throw new Error(`Playwright storage state cookie ${index + 1} has an invalid shape.`);
    }

    // Partitioned cookies depend on the browser's top-level-site partition key.
    // The HTTP crawler cannot reproduce that context, so never replay them.
    if (raw.partitionKey !== undefined) return [];

    return [{
      name: raw.name,
      value: raw.value,
      domain: raw.domain,
      path: raw.path,
      expires: raw.expires,
      secure: raw.secure,
    }];
  });
}

async function hasRealDirectoryPath(directoryPath: string): Promise<boolean> {
  const absolutePath = path.resolve(directoryPath);
  const root = path.parse(absolutePath).root;
  let current = root;
  try {
    const rootInfo = await lstat(root);
    if (rootInfo.isSymbolicLink() || !rootInfo.isDirectory()) return false;
    for (const segment of path.relative(root, absolutePath).split(path.sep).filter(Boolean)) {
      current = path.join(current, segment);
      const info = await lstat(current);
      if (info.isSymbolicLink() || !info.isDirectory()) return false;
    }
    return true;
  } catch {
    return false;
  }
}

/** Read a private, bounded Playwright state file without following symlinks. */
export async function loadPlaywrightCookies(filePath: string): Promise<SafeHttpCookie[]> {
  if (!await hasRealDirectoryPath(path.dirname(filePath))) {
    throw new Error('Playwright storage-state parent path must contain only real directories.');
  }
  if (process.platform === 'win32') {
    try {
      const linkInfo = await lstat(filePath);
      if (linkInfo.isSymbolicLink()) {
        throw new Error('Playwright storage-state file must not be a symlink.');
      }
    } catch {
      throw new Error('Playwright storage-state file must be a regular file (symlinks are not allowed) no larger than 1 MB.');
    }
  }
  const flags = process.platform === 'win32'
    ? 'r'
    : constants.O_RDONLY | constants.O_NOFOLLOW;
  let handle: FileHandle;
  try {
    handle = await open(filePath, flags);
  } catch {
    throw new Error('Playwright storage-state file must be a regular file (symlinks are not allowed) no larger than 1 MB.');
  }

  try {
    const metadata = await handle.stat();
    if (!metadata.isFile() || metadata.size > 1_000_000) {
      throw new Error('Playwright storage-state file must be a regular file no larger than 1 MB.');
    }
    if (process.platform !== 'win32' && (metadata.mode & 0o077) !== 0) {
      throw new Error('Playwright storage-state permissions are too broad; run chmod 600 on the file.');
    }

    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let position = 0;
    while (totalBytes <= 1_000_000) {
      const buffer = Buffer.alloc(Math.min(64_000, 1_000_001 - totalBytes));
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, position);
      if (bytesRead === 0) break;
      totalBytes += bytesRead;
      position += bytesRead;
      if (totalBytes > 1_000_000) {
        throw new Error('Playwright storage-state file must be a regular file no larger than 1 MB.');
      }
      chunks.push(buffer.subarray(0, bytesRead));
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown;
    } catch {
      throw new Error('Playwright storage-state file must contain valid JSON.');
    }
    return parsePlaywrightStorageState(parsed);
  } finally {
    await handle.close();
  }
}
