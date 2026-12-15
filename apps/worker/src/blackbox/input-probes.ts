import { randomUUID } from 'node:crypto';
import type { CrawlResult } from './crawler.js';
import type { BlackboxScope } from './scope.js';
import { validateTargetUrl } from './scope.js';
import {
  isPotentiallyStateChangingUrl,
  safeHttpRequest,
  type SafeHttpCookie,
} from './safe-http-client.js';
import type { SafeRequest } from './crawler.js';

export interface InputProbeOptions {
  readonly maxProbes?: number;
  readonly candidateUrls?: readonly string[];
  readonly timeoutMs?: number;
  readonly minRequestIntervalMs?: number;
  readonly maxResponseBytes?: number;
  readonly signal?: AbortSignal;
  readonly headers?: Readonly<Record<string, string>>;
  readonly cookies?: readonly SafeHttpCookie[];
}

interface ProbeCandidate {
  readonly url: URL;
  readonly parameter: string;
}

const SENSITIVE_PARAMETER = /(?:password|passwd|secret|token|session|auth|cookie|csrf|xsrf|email|phone|mobile|ssn|pid|credential|signature|private|key|code)/iu;
const MAX_PROBES = 20;

/**
 * Make bounded GET requests with a unique inert custom-element marker in already
 * discovered query parameters. A raw reflection is a review lead only: this does
 * not execute script and never labels the behavior as a confirmed XSS.
 */
export async function probeReflectedMarkup(
  crawl: CrawlResult,
  scope: BlackboxScope,
  options: InputProbeOptions = {},
  request: SafeRequest = safeHttpRequest,
): Promise<CrawlResult> {
  const maxProbes = options.maxProbes ?? MAX_PROBES;
  const timeoutMs = options.timeoutMs ?? 10_000;
  const minRequestIntervalMs = options.minRequestIntervalMs ?? 0;
  const maxResponseBytes = options.maxResponseBytes ?? 256_000;
  if (!Number.isInteger(maxProbes) || maxProbes < 1 || maxProbes > MAX_PROBES ||
      !Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 120_000 ||
      !Number.isInteger(minRequestIntervalMs) || minRequestIntervalMs < 0 || minRequestIntervalMs > 60_000 ||
      !Number.isInteger(maxResponseBytes) || maxResponseBytes < 1 || maxResponseBytes > 1_000_000) {
    throw new Error('Input probe limits are invalid.');
  }

  if (options.candidateUrls !== undefined && (!Array.isArray(options.candidateUrls) || options.candidateUrls.length > MAX_PROBES || options.candidateUrls.some(url => typeof url !== 'string' || url.length > 4096))) {
    throw new Error('Input probe candidate URL list is invalid.');
  }
  const selectedUrls = options.candidateUrls === undefined ? undefined : new Set(options.candidateUrls);
  const candidates = new Map<string, ProbeCandidate>();
  const discoveredUrls = [
    ...crawl.pages.map(page => page.url),
    ...crawl.pages.flatMap(page => page.references.map(reference => reference.url)),
  ];
  for (const rawUrl of discoveredUrls) {
    if (selectedUrls !== undefined && !selectedUrls.has(rawUrl)) continue;
    let url: URL;
    try { url = new URL(rawUrl); } catch { continue; }
    if (isPotentiallyStateChangingUrl(url)) continue;
    const decision = validateTargetUrl(url.toString(), scope);
    if (!decision.allowed) continue;
    for (const parameter of new Set(url.searchParams.keys())) {
      if (!/^[a-z0-9_.-]{1,80}$/iu.test(parameter) || SENSITIVE_PARAMETER.test(parameter)) continue;
      const key = `${url.origin}${url.pathname.toLowerCase()}\u0000${parameter.toLowerCase()}`;
      if (!candidates.has(key)) candidates.set(key, { url: new URL(url.toString()), parameter });
    }
  }

  const pages = new Map(crawl.pages.map(page => [page.url, page]));
  for (const candidate of [...candidates.values()].slice(0, maxProbes)) {
    if (options.signal?.aborted) break;
    const inertTag = `<shannon-probe-${randomUUID()}>`;
    const probeUrl = new URL(candidate.url);
    const safeParameters = [...probeUrl.searchParams.keys()].filter(name =>
      /^[a-z0-9_.-]{1,80}$/iu.test(name) && !SENSITIVE_PARAMETER.test(name),
    );
    probeUrl.search = '';
    for (const name of safeParameters) {
      probeUrl.searchParams.set(name, name.toLowerCase() === candidate.parameter.toLowerCase() ? inertTag : 'probe');
    }

    try {
      const response = await request(probeUrl.toString(), scope, {
        method: 'GET',
        timeoutMs,
        minRequestIntervalMs,
        maxResponseBytes,
        maxRedirects: 0,
        ...(options.signal !== undefined && { signal: options.signal }),
        ...(options.headers !== undefined && { headers: options.headers }),
        ...(options.cookies !== undefined && { cookies: options.cookies }),
      });
      const contentType = String(response.headers['content-type'] ?? '').toLowerCase();
      if (!/^text\/html(?:\s*;|$)|application\/xhtml\+xml(?:\s*;|$)/u.test(contentType)) continue;
      if (!response.body.includes(Buffer.from(inertTag, 'utf8'))) continue;

      const matchingPage = [...pages.values()].find(page => {
        try {
          const existing = new URL(page.url);
          return existing.origin === candidate.url.origin && existing.pathname === candidate.url.pathname;
        } catch { return false; }
      });
      if (!matchingPage) continue;
      const finding = {
        id: 'reflected-inert-markup',
        title: 'Inert HTML marker reflected without escaping',
        severity: 'info' as const,
        evidence: `A unique inert custom-element marker in query parameter "${candidate.parameter}" appeared unescaped in an HTML response. Script execution was not attempted; verify the rendering context manually.`,
        recommendation: 'Review the exact output context and apply context-aware output encoding. Confirm impact with a harmless browser-based proof before reporting.',
      };
      pages.set(matchingPage.url, {
        ...matchingPage,
        headerFindings: [...matchingPage.headerFindings, finding],
      });
    } catch {
      // Probe failures are not findings; the baseline crawl already records its own failures.
    }
  }
  return { ...crawl, pages: [...pages.values()] };
}
