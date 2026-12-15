import { createHash, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, mkdir, open, readFile, rename, rm } from 'node:fs/promises';
import path from 'node:path';

import type { BlackboxReport } from './report.js';
import { sanitizeParameterName } from './parameter-analysis.js';

export type FindingDisposition = 'observed' | 'needs-review' | 'confirmed' | 'false-positive' | 'accepted-risk';

export interface StoredFinding {
  readonly id: string;
  readonly fingerprint: string;
  readonly target: string;
  readonly ruleId: string;
  readonly title: string;
  readonly severity: 'low' | 'medium' | 'high' | 'info';
  readonly url: string;
  readonly evidence: string;
  readonly recommendation: string;
  readonly status: FindingDisposition;
  readonly firstSeenAt: string;
  readonly lastSeenAt: string;
  readonly dispositionNote?: string;
  readonly dispositionUpdatedAt?: string;
}

export interface FindingStore {
  readonly schemaVersion: 1;
  readonly updatedAt: string;
  readonly findings: readonly StoredFinding[];
}

export interface FindingStoreSyncResult {
  readonly store: FindingStore;
  readonly added: number;
  readonly refreshed: number;
  readonly retained: number;
}

const MAX_STORE_BYTES = 10 * 1024 * 1024;
const MAX_FINDINGS = 50_000;
const SENSITIVE_PATH_MARKERS = new Set([
  'reset', 'reset-password', 'password-reset', 'invite', 'invitation',
  'magic-link', 'verify', 'verification', 'token', 'access-token',
  'refresh-token', 'session-token',
]);
const DISPOSITIONS = new Set<FindingDisposition>([
  'observed', 'needs-review', 'confirmed', 'false-positive', 'accepted-risk',
]);

export class FindingStoreError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'FindingStoreError';
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isIsoDate(value: unknown): value is string {
  return typeof value === 'string' && Number.isFinite(Date.parse(value));
}

function isSafeStoredUrl(value: unknown): value is string {
  if (typeof value !== 'string' || value.length > 4096) return false;
  try {
    return sanitizeHttpUrl(value) === value;
  } catch {
    return false;
  }
}

function isStoredFinding(value: unknown): value is StoredFinding {
  if (!isRecord(value)) return false;
  return typeof value.id === 'string' && /^[a-f0-9]{64}$/u.test(value.id) &&
    typeof value.fingerprint === 'string' && value.id === value.fingerprint &&
    /^[a-f0-9]{64}$/u.test(value.fingerprint) &&
    isSafeStoredUrl(value.target) &&
    typeof value.ruleId === 'string' && value.ruleId.length <= 256 &&
    typeof value.title === 'string' && value.title.length <= 512 &&
    ['low', 'medium', 'high', 'info'].includes(String(value.severity)) &&
    isSafeStoredUrl(value.url) &&
    typeof value.evidence === 'string' && value.evidence.length <= 4000 &&
    typeof value.recommendation === 'string' && value.recommendation.length <= 4000 &&
    DISPOSITIONS.has(value.status as FindingDisposition) &&
    isIsoDate(value.firstSeenAt) && isIsoDate(value.lastSeenAt) &&
    (value.dispositionNote === undefined || (typeof value.dispositionNote === 'string' && value.dispositionNote.length <= 2000)) &&
    (value.dispositionUpdatedAt === undefined || isIsoDate(value.dispositionUpdatedAt));
}

function validateStore(value: unknown): FindingStore {
  if (!isRecord(value) || value.schemaVersion !== 1 || !isIsoDate(value.updatedAt) ||
      !Array.isArray(value.findings) || value.findings.length > MAX_FINDINGS ||
      !value.findings.every(isStoredFinding)) {
    throw new FindingStoreError('Finding store is malformed or uses an unsupported schema version.');
  }
  const ids = new Set<string>();
  for (const finding of value.findings) {
    if (ids.has(finding.id)) throw new FindingStoreError('Finding store contains duplicate finding identifiers.');
    ids.add(finding.id);
  }
  return value as unknown as FindingStore;
}

function sanitizeHttpUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) {
      throw new Error('Unsupported URL.');
    }
    const queryEntries = [...parsed.searchParams.entries()];
    if (queryEntries.length > 0) {
      parsed.search = '';
      for (const [key] of queryEntries) {
        parsed.searchParams.append(sanitizeParameterName(key), '[REDACTED]');
      }
    }
    const segments = parsed.pathname.split('/');
    for (let index = 1; index < segments.length; index++) {
      if (SENSITIVE_PATH_MARKERS.has((segments[index - 1] ?? '').toLowerCase())) {
        segments[index] = '[REDACTED]';
      }
    }
    parsed.pathname = segments.join('/');
    parsed.hash = '';
    return parsed.toString();
  } catch {
    throw new FindingStoreError('A finding contains an invalid or unsafe URL.');
  }
}

function sanitizeStoredText(value: string): string {
  const sanitized = value
    .replace(/https?:\/\/[^\s"'<>]+/giu, rawUrl => {
      const trailing = /[),.;]+$/u.exec(rawUrl)?.[0] ?? '';
      const candidate = trailing ? rawUrl.slice(0, -trailing.length) : rawUrl;
      try {
        return sanitizeHttpUrl(candidate) + trailing;
      } catch {
        return '[REDACTED_URL]';
      }
    })
    .replace(/(token|secret|password|passwd|api[_-]?key|authorization|auth|session|cookie|code|state|nonce|signature|credential|csrf|xsrf)(\s*[:=]\s*)(?:[a-z][a-z0-9_-]*\s+)?[^\s,;]+/giu, '$1$2[REDACTED]')
    .replace(/[\u0000-\u001f\u007f]/gu, ' ');
  return sanitized.slice(0, 4000);
}

function fingerprint(target: string, ruleId: string, url: string): string {
  const canonicalUrl = new URL(sanitizeHttpUrl(url));
  canonicalUrl.search = '';
  return createHash('sha256').update([target, ruleId, canonicalUrl.toString()].join('\u0000')).digest('hex');
}

async function readStore(storePath: string): Promise<FindingStore> {
  try {
    const metadata = await lstat(storePath);
    if (metadata.isSymbolicLink() || !metadata.isFile()) {
      throw new FindingStoreError('Finding store path must be a regular file, not a symlink.');
    }
    if (metadata.size > MAX_STORE_BYTES) throw new FindingStoreError('Finding store exceeds the 10 MB safety limit.');
    if (process.platform !== 'win32' && (metadata.mode & 0o077) !== 0) {
      throw new FindingStoreError('Finding store permissions are too broad; run chmod 600 on the file.');
    }

    const flags = process.platform === 'win32'
      ? 'r'
      : constants.O_RDONLY | constants.O_NOFOLLOW;
    const handle = await open(storePath, flags);
    try {
      const openedMetadata = await handle.stat();
      if (!openedMetadata.isFile() || openedMetadata.size > MAX_STORE_BYTES) {
        throw new FindingStoreError('Finding store exceeds the 10 MB safety limit or is not a regular file.');
      }
      if (process.platform !== 'win32' && (openedMetadata.mode & 0o077) !== 0) {
        throw new FindingStoreError('Finding store permissions are too broad; run chmod 600 on the file.');
      }

      const chunks: Buffer[] = [];
      let totalBytes = 0;
      let position = 0;
      while (totalBytes <= MAX_STORE_BYTES) {
        const buffer = Buffer.alloc(Math.min(64_000, MAX_STORE_BYTES + 1 - totalBytes));
        const { bytesRead } = await handle.read(buffer, 0, buffer.length, position);
        if (bytesRead === 0) break;
        totalBytes += bytesRead;
        position += bytesRead;
        if (totalBytes > MAX_STORE_BYTES) {
          throw new FindingStoreError('Finding store exceeds the 10 MB safety limit.');
        }
        chunks.push(buffer.subarray(0, bytesRead));
      }
      return validateStore(JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown);
    } finally {
      await handle.close();
    }
  } catch (error) {
    if (isRecord(error) && error.code === 'ENOENT') {
      return { schemaVersion: 1, updatedAt: new Date(0).toISOString(), findings: [] };
    }
    if (error instanceof FindingStoreError) throw error;
    throw new FindingStoreError('Unable to read or parse the finding store.');
  }
}

async function writeStore(storePath: string, store: FindingStore): Promise<void> {
  validateStore(store);
  if (store.findings.length > MAX_FINDINGS) throw new FindingStoreError('Finding store exceeds the finding-count limit.');
  const serialized = JSON.stringify(store, null, 2) + '\n';
  if (Buffer.byteLength(serialized, 'utf8') > MAX_STORE_BYTES) {
    throw new FindingStoreError('Finding store exceeds the 10 MB safety limit.');
  }
  const directory = path.dirname(storePath);
  const fileName = path.basename(storePath);
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const directoryMetadata = await lstat(directory);
  if (directoryMetadata.isSymbolicLink() || !directoryMetadata.isDirectory()) {
    throw new FindingStoreError('Finding store parent path must be a real directory.');
  }
  if (process.platform !== 'win32' && (directoryMetadata.mode & 0o077) !== 0) {
    throw new FindingStoreError('Finding store parent directory permissions are too broad; run chmod 700 on the directory.');
  }
  try {
    const existing = await lstat(storePath);
    if (existing.isSymbolicLink() || !existing.isFile()) {
      throw new FindingStoreError('Finding store path must be a regular file, not a symlink.');
    }
  } catch (error) {
    if (!(isRecord(error) && error.code === 'ENOENT')) throw error;
  }

  const temporaryPath = path.join(directory, `.${fileName}.${randomUUID()}.tmp`);
  let handle: Awaited<ReturnType<typeof open>> | undefined;
  try {
    handle = await open(temporaryPath, 'wx', 0o600);
    await handle.writeFile(serialized, 'utf8');
    await handle.sync();
    await handle.close();
    handle = undefined;
    await rename(temporaryPath, storePath);
  } catch {
    throw new FindingStoreError('Unable to atomically write the finding store.');
  } finally {
    if (handle) await handle.close().catch(() => undefined);
    await rm(temporaryPath, { force: true }).catch(() => undefined);
  }
}

export async function loadFindingStore(storePath: string): Promise<FindingStore> {
  return readStore(path.resolve(storePath));
}

/** Import deterministic observations. Analyst dispositions persist across later scans. */
export async function syncFindingStore(
  storePath: string,
  report: BlackboxReport,
  now = new Date().toISOString(),
): Promise<FindingStoreSyncResult> {
  if (!isIsoDate(now)) throw new FindingStoreError('Sync timestamp must be a valid ISO date.');
  const existingStore = await readStore(path.resolve(storePath));
  const safeTarget = sanitizeHttpUrl(report.target);
  const byFingerprint = new Map(existingStore.findings.map(item => [item.fingerprint, item]));
  const seen = new Set<string>();
  let added = 0;
  let refreshed = 0;

  for (const finding of report.findings) {
    const safeUrl = sanitizeHttpUrl(finding.url);
    const key = fingerprint(safeTarget, finding.id, safeUrl);
    if (seen.has(key)) continue;
    seen.add(key);
    const previous = byFingerprint.get(key);
    if (previous) {
      byFingerprint.set(key, {
        ...previous, title: sanitizeStoredText(finding.title), severity: finding.severity,
        evidence: sanitizeStoredText(finding.evidence), recommendation: sanitizeStoredText(finding.recommendation), lastSeenAt: now,
      });
      refreshed++;
    } else {
      byFingerprint.set(key, {
        id: key, fingerprint: key, target: safeTarget, ruleId: finding.id,
        title: sanitizeStoredText(finding.title), severity: finding.severity, url: safeUrl,
        evidence: sanitizeStoredText(finding.evidence), recommendation: sanitizeStoredText(finding.recommendation),
        status: 'observed', firstSeenAt: now, lastSeenAt: now,
      });
      added++;
    }
  }

  const findings = [...byFingerprint.values()].sort((a, b) =>
    b.lastSeenAt.localeCompare(a.lastSeenAt) || a.id.localeCompare(b.id));
  const store: FindingStore = { schemaVersion: 1, updatedAt: now, findings };
  await writeStore(path.resolve(storePath), store);
  return { store, added, refreshed, retained: findings.length - added - refreshed };
}

export async function setFindingDisposition(
  storePath: string,
  findingId: string,
  status: FindingDisposition,
  note: string,
  now = new Date().toISOString(),
): Promise<FindingStore> {
  if (!DISPOSITIONS.has(status)) throw new FindingStoreError('Unsupported finding disposition.');
  if (!isIsoDate(now)) throw new FindingStoreError('Disposition timestamp must be a valid ISO date.');
  if (status !== 'observed' && (!note.trim() || note.trim().length > 2000)) {
    throw new FindingStoreError('A non-empty analyst note of at most 2000 characters is required for this disposition.');
  }
  if (note.length > 2000) throw new FindingStoreError('Analyst note exceeds the 2000 character limit.');

  const resolvedPath = path.resolve(storePath);
  const current = await readStore(resolvedPath);
  let found = false;
  const findings = current.findings.map(finding => {
    if (finding.id !== findingId) return finding;
    found = true;
    if (status === 'observed') {
      const { dispositionNote: _note, ...withoutNote } = finding;
      return { ...withoutNote, status, dispositionUpdatedAt: now };
    }
    return { ...finding, status, dispositionNote: note.trim(), dispositionUpdatedAt: now };
  });
  if (!found) throw new FindingStoreError(`Finding not found: ${findingId}`);
  const store: FindingStore = { schemaVersion: 1, updatedAt: now, findings };
  await writeStore(resolvedPath, store);
  return store;
}
