import { execFile as execFileCallback } from 'node:child_process';
import { promisify } from 'node:util';
import { randomUUID } from 'node:crypto';

import type { CrawlFailure, CrawlResult, CrawledPage, DiscoveredReference } from './crawler.js';
import { isPotentiallyStateChangingUrl } from './safe-http-client.js';

const execFile = promisify(execFileCallback);

export interface BrowserDiscoveryOptions {
  readonly maxPages?: number;
  readonly maxDepth?: number;
  readonly timeoutMs?: number;
  readonly maxDurationMs?: number;
  readonly signal?: AbortSignal;
}

export type PlaywrightCliRunner = (
  args: readonly string[],
  timeoutMs: number,
  signal?: AbortSignal,
) => Promise<string>;

function defaultCliRunner(args: readonly string[], timeoutMs: number, signal?: AbortSignal): Promise<string> {
  return execFile('playwright-cli', [...args], {
    timeout: timeoutMs,
    maxBuffer: 2_000_000,
    windowsHide: true,
    ...(signal !== undefined && { signal }),
  }).then(result => result.stdout);
}

function boundedInteger(value: number | undefined, fallback: number, maximum: number): number {
  if (value === undefined) return fallback;
  if (!Number.isInteger(value) || value < 1 || value > maximum) {
    throw new Error('Browser discovery received an invalid bounded limit.');
  }
  return value;
}

function parseCliResult(stdout: string, startUrl: string): CrawlResult {
  let value: unknown;
  try {
    value = JSON.parse(stdout.trim()) as unknown;
  } catch {
    throw new Error('Browser discovery returned malformed output.');
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('Browser discovery returned malformed output.');
  }
  const result = value as Record<string, unknown>;
  if (!Array.isArray(result.pages) || !Array.isArray(result.failures) || !Array.isArray(result.discoveredUrls)) {
    throw new Error('Browser discovery returned malformed output.');
  }
  return {
    startUrl,
    pages: result.pages as CrawledPage[],
    failures: result.failures as CrawlFailure[],
    discoveredUrls: result.discoveredUrls as string[],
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

  const maxPages = boundedInteger(options.maxPages, 25, 100);
  const maxDepth = boundedInteger(options.maxDepth, 2, 5);
  const timeoutMs = boundedInteger(options.timeoutMs, 10_000, 120_000);
  const maxDurationMs = boundedInteger(options.maxDurationMs, 120_000, 900_000);
  const session = `shannon-blackbox-${randomUUID()}`;
  const sessionArg = `-s=${session}`;
  const startedAt = Date.now();
  let opened = false;

  const run = async (args: readonly string[]): Promise<string> => {
    if (options.signal?.aborted) throw new Error('Browser discovery was cancelled.');
    const remaining = maxDurationMs - (Date.now() - startedAt);
    if (remaining <= 0) throw new Error('Browser discovery exceeded its total time limit.');
    return runCli([sessionArg, ...args], Math.min(timeoutMs, remaining), options.signal);
  };

  try {
    await run(['open', 'about:blank']);
    opened = true;
    await run(['state-load', storageStateFile]);

    const origin = target.origin;
    const start = target.toString();
    const stateChangingGuard = isPotentiallyStateChangingUrl.toString();
    const script = `async page => {
      const targetOrigin = ${JSON.stringify(origin)};
      const startUrl = ${JSON.stringify(start)};
      const pageLimit = ${maxPages};
      const depthLimit = ${maxDepth};
      const requestTimeoutMs = ${timeoutMs};
      const totalBudgetMs = ${maxDurationMs};
      const isPotentiallyStateChangingUrl = ${stateChangingGuard};
      const context = page.context();
      await context.route('**/*', async route => {
        let requestUrl;
        try { requestUrl = new URL(route.request().url()); } catch { await route.abort(); return; }
        const method = route.request().method().toUpperCase();
        if (requestUrl.origin !== targetOrigin ||
            !['GET', 'HEAD', 'OPTIONS'].includes(method) ||
            isPotentiallyStateChangingUrl(requestUrl)) {
          await route.abort();
          return;
        }
        await route.continue();
      });

      const queue = [{ url: startUrl, depth: 0 }];
      const visited = new Set();
      const pages = [];
      const failures = [];
      const discoveredUrls = new Set();
      while (queue.length > 0 && pages.length < pageLimit) {
        const remaining = totalBudgetMs - (Date.now() - startedAt);
        if (remaining <= 0) break;
        const item = queue.shift();
        let url;
        try { url = new URL(item.url); } catch { continue; }
        if (url.origin !== targetOrigin || isPotentiallyStateChangingUrl(url) || visited.has(url.href)) continue;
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
          if (resolved.origin !== targetOrigin || isPotentiallyStateChangingUrl(resolved)) return;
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
      function isPotentiallyStateChangingUrl(rawUrl) {
        let url;
        try { url = rawUrl instanceof URL ? rawUrl : new URL(rawUrl); } catch { return true; }
        const riskySegment = /(?:^|[\\/;])(?:logout|logoff|signout|sign-out|delete|remove|revoke|unsubscribe|deactivate|destroy|checkout|purchase|transfer|payment|pay)(?:[\\/;._-]|$)/iu;
        let pathname = url.pathname;
        for (let depth = 0; depth < 4; depth++) {
          const normalized = pathname.replace(/\\\\/gu, '/').replace(/\/{2,}/gu, '/');
          if (riskySegment.test(normalized)) return true;
          let decoded;
          try { decoded = decodeURIComponent(pathname); } catch { return true; }
          if (decoded === pathname) break;
          pathname = decoded;
          if (depth === 3) return true;
        }
        for (const [key, rawValue] of url.searchParams) {
          if (!/^(?:action|operation|intent)$/iu.test(key)) continue;
          let value = rawValue;
          for (let depth = 0; depth < 3; depth++) {
            if (/(?:logout|logoff|signout|delete|remove|revoke|unsubscribe|deactivate|destroy|purchase|transfer|payment|pay)/iu.test(value)) return true;
            let decoded;
            try { decoded = decodeURIComponent(value); } catch { return true; }
            if (decoded === value) break;
            value = decoded;
            if (depth === 2) return true;
          }
        }
        return false;
      }
    }`;

    const stdout = await run(['--raw', 'run-code', script]);
    return parseCliResult(stdout, startUrl);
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
        await run(['close']);
      } catch {
        // Browser cleanup is best-effort; no target-controlled error text is returned.
      }
    }
  }
}
