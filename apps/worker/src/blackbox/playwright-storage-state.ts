import { constants } from 'node:fs';
import { lstat, open, type FileHandle } from 'node:fs/promises';
import path from 'node:path';

import type { SafeHttpCookie } from './safe-http-client.js';

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export interface PlaywrightStateCookie extends SafeHttpCookie {
  readonly httpOnly?: boolean;
  readonly sameSite?: 'Strict' | 'Lax' | 'None';
}

export interface PlaywrightLocalStorageEntry {
  readonly name: string;
  readonly value: string;
}

/**
 * Select bounded localStorage entries for an isolated, same-origin browser context.
 * Values are intentionally returned only to the caller for in-memory replay; callers
 * must never log them or write them to reports. Secret-shaped keys are retained because
 * applications commonly store their authenticated session in localStorage.
 */
export function parsePlaywrightLocalStorageForReplay(
  value: unknown,
  allowedOrigin: string,
): { readonly origin: string; readonly entries: readonly PlaywrightLocalStorageEntry[] } {
  let expectedOrigin: string;
  try {
    const parsedOrigin = new URL(allowedOrigin);
    if ((parsedOrigin.protocol !== 'https:' && parsedOrigin.protocol !== 'http:') ||
        parsedOrigin.username !== '' || parsedOrigin.password !== '') {
      throw new Error('unsupported origin');
    }
    expectedOrigin = parsedOrigin.origin;
  } catch {
    throw new Error('LocalStorage replay requires a valid HTTP(S) target origin.');
  }

  if (!isRecord(value) || !Array.isArray(value.origins) || value.origins.length > 100) {
    throw new Error('Playwright storage state origins must be an array with at most 100 entries.');
  }

  const entries = new Map<string, string>();
  let totalBytes = 0;
  for (const rawOrigin of value.origins) {
    if (!isRecord(rawOrigin) || typeof rawOrigin.origin !== 'string' || !Array.isArray(rawOrigin.localStorage)) continue;
    let origin: URL;
    try {
      origin = new URL(rawOrigin.origin);
    } catch {
      continue;
    }
    if ((origin.protocol !== 'https:' && origin.protocol !== 'http:') ||
        origin.username !== '' || origin.password !== '' || origin.origin !== expectedOrigin) continue;
    if (rawOrigin.localStorage.length > 1000) {
      throw new Error('Playwright localStorage replay exceeds 1000 entries.');
    }
    for (const item of rawOrigin.localStorage) {
      if (!isRecord(item) || typeof item.name !== 'string' || typeof item.value !== 'string') continue;
      const entryBytes = Buffer.byteLength(item.name, 'utf8') + Buffer.byteLength(item.value, 'utf8');
      if (item.name.length === 0 || item.name.length > 256 || Buffer.byteLength(item.value, 'utf8') > 64_000) continue;
      const previous = entries.get(item.name);
      if (previous !== undefined) totalBytes -= Buffer.byteLength(item.name, 'utf8') + Buffer.byteLength(previous, 'utf8');
      totalBytes += entryBytes;
      if (totalBytes > 512_000) {
        throw new Error('Playwright localStorage replay exceeds the 512 KB limit.');
      }
      entries.set(item.name, item.value);
    }
  }

  return {
    origin: expectedOrigin,
    entries: [...entries].sort(([left], [right]) => left.localeCompare(right)).map(([name, entryValue]) => ({
      name,
      value: entryValue,
    })),
  };
}

export interface PlaywrightLocalStorageInventory {
  readonly origin: string;
  readonly keyCount: number;
  readonly keys: readonly string[];
}

/**
 * Inventory same-origin localStorage key names from Playwright state without
 * returning or logging values. Cross-origin entries are ignored.
 */
export function parsePlaywrightLocalStorageInventory(
  value: unknown,
  allowedOrigin: string,
): PlaywrightLocalStorageInventory {
  let expectedOrigin: string;
  try {
    const parsedOrigin = new URL(allowedOrigin);
    if (parsedOrigin.protocol !== 'https:' && parsedOrigin.protocol !== 'http:') {
      throw new Error('unsupported origin');
    }
    expectedOrigin = parsedOrigin.origin;
  } catch {
    throw new Error('LocalStorage inventory requires a valid HTTP(S) target origin.');
  }

  if (!isRecord(value) || !Array.isArray(value.origins) || value.origins.length > 100) {
    throw new Error('Playwright storage state origins must be an array with at most 100 entries.');
  }

  const keys = new Set<string>();
  for (const rawOrigin of value.origins) {
    if (!isRecord(rawOrigin) || typeof rawOrigin.origin !== 'string' || !Array.isArray(rawOrigin.localStorage)) {
      continue;
    }
    let origin: string;
    try {
      origin = new URL(rawOrigin.origin).origin;
    } catch {
      continue;
    }
    if (origin !== expectedOrigin) continue;
    if (rawOrigin.localStorage.length > 1000) {
      throw new Error('Playwright localStorage inventory exceeds 1000 entries.');
    }
    for (const item of rawOrigin.localStorage) {
      if (!isRecord(item) || typeof item.name !== 'string' || item.name.length === 0 || item.name.length > 256) continue;
      // Keep names useful for inventory, but never expose values or secret-shaped names.
      if (/token|secret|password|credential|authorization|api[-_]?key|session[-_]?id/i.test(item.name)) continue;
      keys.add(item.name);
    }
  }

  return {
    origin: expectedOrigin,
    keyCount: keys.size,
    keys: [...keys].sort(),
  };
}

/**
 * Build a minimal Playwright storageState for one exact target origin.
 * Values remain in memory and must only be written to a private temporary file for browser startup.
 */
export function createPlaywrightStorageStateForOrigin(
  value: unknown,
  allowedOrigin: string,
): {
  readonly cookies: PlaywrightStateCookie[];
  readonly origins: readonly { readonly origin: string; readonly localStorage: readonly PlaywrightLocalStorageEntry[] }[];
} {
  const selectedLocalStorage = parsePlaywrightLocalStorageForReplay(value, allowedOrigin);
  const target = new URL(selectedLocalStorage.origin);
  const parsedCookies = parsePlaywrightStorageState(value);
  const rawCookies = isRecord(value) && Array.isArray(value.cookies) ? value.cookies : [];
  const cookies: PlaywrightStateCookie[] = parsedCookies.flatMap(cookie => {
    const domain = cookie.domain.replace(/^\\./u, '').toLowerCase();
    const host = target.hostname.toLowerCase();
    const domainMatches = host === domain || host.endsWith(`.${domain}`);
    const secureMatches = !cookie.secure || target.protocol === 'https:';
    const unexpired = cookie.expires <= 0 || cookie.expires > Date.now() / 1000;
    if (!domainMatches || !secureMatches || !unexpired) return [];
    const original = rawCookies.find(raw =>
      isRecord(raw) &&
      raw.name === cookie.name &&
      raw.value === cookie.value &&
      raw.domain === cookie.domain &&
      raw.path === cookie.path,
    );
    if (!isRecord(original)) return [cookie];
    const sameSite = original.sameSite === 'Strict' || original.sameSite === 'Lax' || original.sameSite === 'None'
      ? original.sameSite
      : undefined;
    return [{
      ...cookie,
      ...(typeof original.httpOnly === 'boolean' && { httpOnly: original.httpOnly }),
      ...(sameSite !== undefined && { sameSite }),
    }];
  });
  return {
    cookies,
    origins: [{ origin: selectedLocalStorage.origin, localStorage: selectedLocalStorage.entries }],
  };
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
export async function loadPlaywrightStorageState(filePath: string): Promise<unknown> {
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
    return parsed;
  } finally {
    await handle.close();
  }
}

/** Load only the cookie portion of a private Playwright storage-state file. */
export async function loadPlaywrightCookies(filePath: string): Promise<SafeHttpCookie[]> {
  return parsePlaywrightStorageState(await loadPlaywrightStorageState(filePath));
}
