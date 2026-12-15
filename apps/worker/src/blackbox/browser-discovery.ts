import { execFile as execFileCallback } from 'node:child_process';
import { promisify } from 'node:util';
import { randomUUID } from 'node:crypto';
import path from 'node:path';

import type { CrawlFailure, CrawlResult, CrawledPage, DiscoveredReference, DiscoveredReferenceKind } from './crawler.js';
import { isPotentiallyStateChangingUrl } from './safe-http-client.js';
import { validateTargetUrl, type BlackboxScope } from './scope.js';

const execFile = promisify(execFileCallback);

export interface BrowserDiscoveryOptions {
  readonly maxPages?: number;
  readonly maxDepth?: number;
  readonly timeoutMs?: number;
  readonly maxDurationMs?: number;
  readonly maxRequests?: number;
  readonly signal?: AbortSignal;
  readonly scope?: BlackboxScope;
}

export type PlaywrightCliRunner = (
  args: readonly string[],
  timeoutMs: number,
  signal?: AbortSignal,
  outputDirectory?: string,
) => Promise<string>;

function defaultCliRunner(
  args: readonly string[],
  timeoutMs: number,
  signal?: AbortSignal,
  outputDirectory?: string,
): Promise<string> {
  return execFile('playwright-cli', [...args], {
    timeout: timeoutMs,
    maxBuffer: 2_000_000,
    windowsHide: true,
    ...(signal !== undefined && { signal }),
    ...(outputDirectory !== undefined && {
      env: { ...process.env, PLAYWRIGHT_MCP_OUTPUT_DIR: outputDirectory },
    }),
  }).then(result => result.stdout);
}

function boundedInteger(value: number | undefined, fallback: number, maximum: number): number {
  if (value === undefined) return fallback;
  if (!Number.isInteger(value) || value < 1 || value > maximum) {
    throw new Error('Browser discovery received an invalid bounded limit.');
  }
  return value;
}

function browserScopeAllowsPath(
  pathname: string,
  allowedPaths: readonly string[] | null,
  excludedPaths: readonly string[],
): boolean {
  const variants = (input: string): string[] | null => {
    const output = new Set<string>();
    let current = input;
    for (let depth = 0; depth < 4; depth++) {
      const normalized = current.replace(/\\/gu, '/').replace(/\/{2,}/gu, '/');
      const trailingSlash = normalized.endsWith('/');
      const segments: string[] = [];
      for (const segment of normalized.split('/')) {
        if (!segment || segment === '.') continue;
        if (segment === '..') { segments.pop(); continue; }
        segments.push(segment);
      }
      const canonical = '/' + segments.join('/') + (trailingSlash && segments.length ? '/' : '');
      output.add(canonical);
      let decoded: string;
      try { decoded = decodeURIComponent(current); } catch { return null; }
      if (decoded === current) return [...output];
      current = decoded;
    }
    if (/%[0-9a-f]{2}/iu.test(current)) return null;
    output.add(current);
    return [...output];
  };
  const matches = (candidate: string, prefix: string): boolean => {
    const normalizedPrefix = prefix.replace(/\\/gu, '/').replace(/\/{2,}/gu, '/').replace(/\/+$/u, '').toLowerCase();
    const value = candidate.toLowerCase();
    return value === normalizedPrefix ||
      value.startsWith(normalizedPrefix === '' ? '/' : normalizedPrefix + '/') ||
      value.startsWith(normalizedPrefix + ';');
  };
  const candidates = variants(pathname);
  if (candidates === null) return false;
  if (allowedPaths !== null && !allowedPaths.some(prefix => {
    const prefixes = variants(prefix);
    return prefixes !== null && candidates.some(candidate => prefixes.some(item => matches(candidate, item)));
  })) return false;
  if (excludedPaths.some(prefix => {
    const prefixes = variants(prefix);
    return prefixes === null || candidates.some(candidate => prefixes.some(item => matches(candidate, item)));
  })) return false;
  return true;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function safeBrowserUrl(raw: unknown, origin: string): string | undefined {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 4096) return undefined;
  try {
    const url = new URL(raw);
    if (url.origin !== origin || isPotentiallyStateChangingUrl(url)) return undefined;
    return url.href;
  } catch {
    return undefined;
  }
}

function parseCliResult(stdout: string, startUrl: string, scope: BlackboxScope): CrawlResult {
  let value: unknown;
  try {
    value = JSON.parse(stdout.trim()) as unknown;
  } catch {
    throw new Error('Browser discovery returned malformed output.');
  }
  if (!isRecord(value) || !Array.isArray(value.pages) || !Array.isArray(value.failures) ||
      !Array.isArray(value.discoveredUrls) || value.pages.length > 100 ||
      value.failures.length > 1000 || value.discoveredUrls.length > 5000) {
    throw new Error('Browser discovery returned malformed or excessive output.');
  }

  const origin = new URL(startUrl).origin;
  const pages: CrawledPage[] = [];
  const seenPages = new Set<string>();
  for (const rawPage of value.pages) {
    if (!isRecord(rawPage)) continue;
    const url = safeBrowserUrl(rawPage.url, origin);
    if (!url || !validateTargetUrl(url, scope).allowed) continue;
    if (seenPages.has(url)) continue;
    seenPages.add(url);

    const references: DiscoveredReference[] = [];
    if (Array.isArray(rawPage.references)) {
      for (const rawReference of rawPage.references.slice(0, 2000)) {
        if (!isRecord(rawReference) || typeof rawReference.kind !== 'string' ||
            !['navigation', 'form', 'script', 'api-reference'].includes(rawReference.kind)) continue;
        const referenceUrl = safeBrowserUrl(rawReference.url, origin);
        if (!referenceUrl || !validateTargetUrl(referenceUrl, scope).allowed) continue;
        const method = typeof rawReference.method === 'string' &&
          /^[A-Z]{1,16}$/u.test(rawReference.method) ? rawReference.method : undefined;
        const parameters = Array.isArray(rawReference.parameters)
          ? [...new Set(rawReference.parameters.filter((item): item is string =>
              typeof item === 'string' && item.length > 0 && item.length <= 256,
            ))].slice(0, 100)
          : [];
        references.push({
          url: referenceUrl,
          kind: rawReference.kind as DiscoveredReferenceKind,
          ...(method !== undefined && { method }),
          ...(parameters.length > 0 && { parameters }),
        });
      }
    }
    const links = Array.isArray(rawPage.links)
      ? [...new Set(rawPage.links.map(link => safeBrowserUrl(link, origin)).filter((link): link is string => link !== undefined && validateTargetUrl(link, scope).allowed))].slice(0, 1000)
      : [];
    const statusCode = typeof rawPage.statusCode === 'number' && Number.isInteger(rawPage.statusCode) &&
      rawPage.statusCode >= 0 && rawPage.statusCode <= 599 ? rawPage.statusCode : 0;
    const depth = typeof rawPage.depth === 'number' && Number.isInteger(rawPage.depth) &&
      rawPage.depth >= 0 && rawPage.depth <= 5 ? rawPage.depth : 0;
    const contentType = typeof rawPage.contentType === 'string' ? rawPage.contentType.slice(0, 200) : '';
    pages.push({ url, statusCode, depth, contentType, links, references, headerFindings: [] });
  }

  const failures: CrawlFailure[] = value.failures.flatMap(rawFailure => {
    if (!isRecord(rawFailure)) return [];
    const url = safeBrowserUrl(rawFailure.url, origin);
    if (!url || !validateTargetUrl(url, scope).allowed) return [];
    const code = typeof rawFailure.code === 'string' && /^[A-Z0-9_]{1,64}$/u.test(rawFailure.code)
      ? rawFailure.code
      : 'BROWSER_NAVIGATION_FAILED';
    return [{ url, code, message: 'Browser navigation failed or was blocked.' }];
  });
  const discoveredUrls = [...new Set(
    value.discoveredUrls
      .map(url => safeBrowserUrl(url, origin))
      .filter((url): url is string => url !== undefined && validateTargetUrl(url, scope).allowed),
  )];

  return {
    startUrl,
    pages,
    failures,
    discoveredUrls,
    sitemapUrls: [],
    robotsDisallowedPaths: [],
  };
}

/**
 * Run same-origin, read-only browser discovery through Shannon's installed Playwright CLI.
 * The supplied storage-state file must already be filtered to the authorized origin.
 */
export async function discoverWithPlaywright(
  startUrl: string,
  storageStateFile: string,
  options: BrowserDiscoveryOptions = {},
  runCli: PlaywrightCliRunner = defaultCliRunner,
): Promise<CrawlResult> {
  let target: URL;
  try {
    target = new URL(startUrl);
  } catch {
    throw new Error('Browser discovery requires a valid target URL.');
  }
  if ((target.protocol !== 'https:' && target.protocol !== 'http:') ||
      target.username !== '' || target.password !== '') {
    throw new Error('Browser discovery requires a credential-free HTTP(S) target.');
  }

  const scope = options.scope ?? {
    allowedHosts: [target.hostname],
    allowedPorts: [target.port ? Number(target.port) : target.protocol === 'https:' ? 443 : 80],
  };
  if (!validateTargetUrl(target.href, scope).allowed) {
    throw new Error('Browser discovery target is outside the configured scope.');
  }
  const maxPages = boundedInteger(options.maxPages, 25, 100);
  const maxDepth = boundedInteger(options.maxDepth, 2, 5);
  const timeoutMs = boundedInteger(options.timeoutMs, 10_000, 120_000);
  const maxDurationMs = boundedInteger(options.maxDurationMs, 120_000, 900_000);
  const maxRequests = boundedInteger(options.maxRequests, 1000, 5000);
  const session = `shannon-blackbox-${randomUUID()}`;
  const sessionArg = `-s=${session}`;
  const startedAt = Date.now();
  let opened = false;

  const run = async (args: readonly string[]): Promise<string> => {
    if (options.signal?.aborted) throw new Error('Browser discovery was cancelled.');
    const remaining = maxDurationMs - (Date.now() - startedAt);
    if (remaining <= 0) throw new Error('Browser discovery exceeded its total time limit.');
    return runCli(
      [sessionArg, ...args],
      Math.min(timeoutMs, remaining),
      options.signal,
      path.dirname(storageStateFile),
    );
  };

  try {
    opened = true;
    await run(['open', 'about:blank']);
    await run(['state-load', storageStateFile]);

    const origin = target.origin;
    const start = target.toString();
    const script = `async page => {
      const targetOrigin = ${JSON.stringify(origin)};
      const startUrl = ${JSON.stringify(start)};
      const pageLimit = ${maxPages};
      const depthLimit = ${maxDepth};
      const requestTimeoutMs = ${timeoutMs};
      const totalBudgetMs = ${maxDurationMs};
      const requestLimit = ${maxRequests};\n      const scopePolicy = ${JSON.stringify({ allowedPaths: scope.allowedPaths ?? null, excludedPaths: scope.excludedPaths ?? [] })};\n      const browserScopeAllowsPath = ${browserScopeAllowsPath.toString()};
      const isPotentiallyStateChangingUrl = ${isPotentiallyStateChangingUrl.toString()};
      const context = page.context();
      let requestCount = 0;
      await context.route('**/*', async route => {
        requestCount++;
        const resourceType = route.request().resourceType();
        let requestUrl;
        try { requestUrl = new URL(route.request().url()); } catch { await route.abort(); return; }
        const method = route.request().method().toUpperCase();
        if (requestCount > requestLimit ||
            !['document', 'script', 'xhr', 'fetch', 'stylesheet'].includes(resourceType) ||
            requestUrl.origin !== targetOrigin ||\n            !browserScopeAllowsPath(requestUrl.pathname, scopePolicy.allowedPaths, scopePolicy.excludedPaths) ||
            !['GET', 'HEAD', 'OPTIONS'].includes(method) ||
            isPotentiallyStateChangingUrl(requestUrl)) {
          await route.abort();
          return;
        }
        await route.continue();
      });

      const browserStartedAt = Date.now();
      const queue = [{ url: startUrl, depth: 0 }];
      const visited = new Set();
      const pages = [];
      const failures = [];
      const discoveredUrls = new Set();
      while (queue.length > 0 && pages.length < pageLimit) {
        const remaining = totalBudgetMs - (Date.now() - browserStartedAt);
        if (remaining <= 0) break;
        const item = queue.shift();
        let url;
        try { url = new URL(item.url); } catch { continue; }
        if (url.origin !== targetOrigin || !browserScopeAllowsPath(url.pathname, scopePolicy.allowedPaths, scopePolicy.excludedPaths) || isPotentiallyStateChangingUrl(url) || visited.has(url.href)) continue;
        visited.add(url.href);
        discoveredUrls.add(url.href);
        let response;
        try {
          response = await page.goto(url.href, {
            waitUntil: 'domcontentloaded',
            timeout: Math.min(requestTimeoutMs, remaining),
          });
        } catch {
          failures.push({ url: url.href, code: 'BROWSER_NAVIGATION_FAILED', message: 'Browser navigation failed or was blocked.' });
          continue;
        }
        if (!response) {
          failures.push({ url: url.href, code: 'BROWSER_NO_RESPONSE', message: 'Browser navigation did not receive a response.' });
          continue;
        }
        const extracted = await page.evaluate(() => {
          const resolve = value => {
            try {
              const url = new URL(value, document.baseURI);
              if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
              url.hash = '';
              return url.href;
            } catch { return null; }
          };
          const links = [...document.querySelectorAll('a[href]')].map(item => resolve(item.href)).filter(Boolean).slice(0, 1000);
          const forms = [...document.querySelectorAll('form[action]')].map(item => ({
            url: resolve(item.action),
            method: (item.method || 'get').toUpperCase(),
          })).filter(item => item.url).slice(0, 250);
          const scripts = [...document.querySelectorAll('script[src]')].map(item => resolve(item.src)).filter(Boolean).slice(0, 250);
          const resources = performance.getEntriesByType('resource').map(item => resolve(item.name)).filter(Boolean).slice(0, 1000);
          return { links, forms, scripts, resources };
        });
        const references = [];
        const add = (raw, kind, method) => {
          let resolved;
          try { resolved = new URL(raw); } catch { return; }
          if (resolved.origin !== targetOrigin || !browserScopeAllowsPath(resolved.pathname, scopePolicy.allowedPaths, scopePolicy.excludedPaths) || isPotentiallyStateChangingUrl(resolved)) return;
          const urlValue = resolved.href;
          const parameters = [...new Set([...resolved.searchParams.keys()])].sort();
          const key = kind + ':' + (method || '') + ':' + urlValue;
          if (references.some(reference => reference.__key === key)) return;
          references.push({
            __key: key,
            url: urlValue,
            kind,
            ...(method ? { method } : {}),
            ...(parameters.length ? { parameters } : {}),
          });
        };
        for (const link of extracted.links) add(link, 'navigation');
        for (const form of extracted.forms) add(form.url, 'form', form.method);
        for (const scriptUrl of extracted.scripts) add(scriptUrl, 'script');
        for (const resource of extracted.resources) {
          if (/\/(?:api|graphql|rest|v\d+)(?:\/|$)/iu.test(new URL(resource).pathname)) add(resource, 'api-reference');
        }
        const safeReferences = references.map(({ __key, ...reference }) => reference);
        const pageUrl = page.url();
        const links = safeReferences.filter(reference => reference.kind === 'navigation').map(reference => reference.url);
        pages.push({
          url: pageUrl,
          statusCode: response.status(),
          depth: item.depth,
          contentType: response.headers()['content-type'] || '',
          links,
          references: safeReferences,
          headerFindings: [],
        });
        for (const reference of safeReferences) {
          discoveredUrls.add(reference.url);
          if (reference.kind === 'navigation' && item.depth < depthLimit && queue.length < pageLimit * 10) {
            queue.push({ url: reference.url, depth: item.depth + 1 });
          }
        }
      }
      return {
        pages,
        failures,
        discoveredUrls: [...discoveredUrls],
      };

    }`;

    const stdout = await run(['--raw', 'run-code', script]);
    return parseCliResult(stdout, startUrl, scope);
  } catch {
    return {
      startUrl,
      pages: [],
      failures: [{ url: startUrl, code: 'BROWSER_DISCOVERY_FAILED', message: 'Browser discovery failed or exceeded its safety budget.' }],
      discoveredUrls: [],
      sitemapUrls: [],
      robotsDisallowedPaths: [],
    };
  } finally {
    if (opened) {
      try {
        await runCli([sessionArg, 'close'], Math.min(timeoutMs, 10_000), undefined, path.dirname(storageStateFile));
      } catch {
        // Browser cleanup is best-effort; no target-controlled error text is returned.
      }
    }
  }
}
