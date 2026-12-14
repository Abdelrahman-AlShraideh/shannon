import type { BlackboxScope, ScopeDecision } from './scope.js';
import { validateTargetUrl } from './scope.js';
import { safeHttpRequest, type SafeHttpResponse } from './safe-http-client.js';
import { analyzeSecurityHeaders, type HeaderFinding } from './security-headers.js';

export interface CrawlOptions {
  readonly maxPages?: number;
  readonly maxDepth?: number;
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
}

export interface CrawledPage {
  readonly url: string;
  readonly statusCode: number;
  readonly depth: number;
  readonly contentType: string;
  readonly title?: string;
  readonly links: readonly string[];
  readonly headerFindings: readonly HeaderFinding[];
}

export interface CrawlFailure {
  readonly url: string;
  readonly code: string;
  readonly message: string;
}

export interface CrawlResult {
  readonly startUrl: string;
  readonly pages: readonly CrawledPage[];
  readonly failures: readonly CrawlFailure[];
  readonly discoveredUrls: readonly string[];
}

export type SafeRequest = typeof safeHttpRequest;

interface QueueItem {
  readonly url: string;
  readonly depth: number;
}

function normalizeExtractedValue(value: string): string {
  return value
    .replace(/&amp;/giu, '&')
    .replace(/&#x27;/giu, "'")
    .replace(/&#39;/giu, "'")
    .replace(/&quot;/giu, '"')
    .trim();
}

/**
 * Extract ordinary anchor hrefs from HTML without executing scripts or loading assets.
 * This deliberately avoids form actions, scripts, frames, and resource URLs because
 * crawling those automatically can cause side effects or expand the request surface.
 */
export function extractHtmlLinks(html: string, baseUrl: string): string[] {
  const links = new Set<string>();
  const hrefPattern = /<a\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/giu;

  for (const match of html.matchAll(hrefPattern)) {
    const raw = normalizeExtractedValue(match[1] ?? match[2] ?? match[3] ?? '');
    if (!raw || raw.startsWith('#')) continue;

    try {
      const url = new URL(raw, baseUrl);
      if (url.protocol !== 'http:' && url.protocol !== 'https:') continue;
      url.hash = '';
      links.add(url.toString());
    } catch {
      // Ignore malformed links; one bad link must not stop the crawl.
    }
  }

  return [...links];
}

function getHeaderValue(
  headers: SafeHttpResponse['headers'],
  name: string,
): string {
  const value = headers[name];
  if (Array.isArray(value)) return value.join(', ');
  return value ?? '';
}

function extractTitle(html: string): string | undefined {
  const match = /<title\b[^>]*>([\s\S]*?)<\/title\s*>/iu.exec(html);
  if (!match?.[1]) return undefined;
  const title = match[1].replace(/<[^>]*>/gu, ' ').replace(/\s+/gu, ' ').trim();
  return title.length > 0 ? title.slice(0, 300) : undefined;
}

function validateOptions(options: CrawlOptions): Required<CrawlOptions> {
  const normalized = {
    maxPages: options.maxPages ?? 25,
    maxDepth: options.maxDepth ?? 2,
    timeoutMs: options.timeoutMs ?? 10_000,
    maxResponseBytes: options.maxResponseBytes ?? 1_000_000,
  };

  if (
    !Number.isInteger(normalized.maxPages) ||
    normalized.maxPages < 1 ||
    normalized.maxPages > 100 ||
    !Number.isInteger(normalized.maxDepth) ||
    normalized.maxDepth < 0 ||
    normalized.maxDepth > 5 ||
    !Number.isInteger(normalized.timeoutMs) ||
    normalized.timeoutMs < 1 ||
    !Number.isInteger(normalized.maxResponseBytes) ||
    normalized.maxResponseBytes < 1
  ) {
    throw new Error('Invalid crawl limits.');
  }

  return normalized;
}

/**
 * Conservative, sequential HTML crawler. Every request is passed through the scoped
 * safe HTTP client; out-of-scope links are discarded before DNS resolution or transport.
 */
export async function crawlTarget(
  startUrl: string,
  scope: BlackboxScope,
  options: CrawlOptions = {},
  request: SafeRequest = safeHttpRequest,
): Promise<CrawlResult> {
  const limits = validateOptions(options);
  const startDecision = validateTargetUrl(startUrl, scope);

  if (!startDecision.allowed) {
    throw new Error(`Crawl start URL rejected by scope: ${startDecision.code}`);
  }

  const queue: QueueItem[] = [{ url: startDecision.normalizedUrl, depth: 0 }];
  const queued = new Set<string>([startDecision.normalizedUrl]);
  const visited = new Set<string>();
  const pages: CrawledPage[] = [];
  const failures: CrawlFailure[] = [];
  const discoveredUrls = new Set<string>();

  while (queue.length > 0 && pages.length < limits.maxPages) {
    const item = queue.shift();
    if (!item || visited.has(item.url)) continue;
    visited.add(item.url);

    let response: SafeHttpResponse;

    try {
      response = await request(item.url, scope, {
        method: 'GET',
        timeoutMs: limits.timeoutMs,
        maxResponseBytes: limits.maxResponseBytes,
        maxRedirects: 3,
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      const code = error instanceof Error && 'code' in error &&
        typeof error.code === 'string'
        ? error.code
        : 'REQUEST_FAILED';
      failures.push({ url: item.url, code, message });
      continue;
    }

    const contentType = getHeaderValue(response.headers, 'content-type').toLowerCase();
    const isHtml = contentType.includes('text/html') ||
      contentType.includes('application/xhtml+xml');

    if (!isHtml) {
      pages.push({
        url: response.url,
        statusCode: response.statusCode,
        depth: item.depth,
        contentType,
        links: [],
        headerFindings: analyzeSecurityHeaders(response.headers, {
          isHttps: new URL(response.url).protocol === 'https:',
        }),
      });
      continue;
    }

    const html = response.body.toString('utf8');
    const inScopeLinks = extractHtmlLinks(html, response.url)
      .map(link => validateTargetUrl(link, scope))
      .filter((decision): decision is Extract<ScopeDecision, { allowed: true }> =>
        decision.allowed,
      )
      .map(decision => decision.normalizedUrl);

    const uniqueLinks = [...new Set(inScopeLinks)];
    const title = extractTitle(html);

    pages.push({
      url: response.url,
      statusCode: response.statusCode,
      depth: item.depth,
      contentType,
      ...(title !== undefined && { title }),
      links: uniqueLinks,
      headerFindings: analyzeSecurityHeaders(response.headers, {
        isHttps: new URL(response.url).protocol === 'https:',
      }),
    });

    for (const link of uniqueLinks) {
      discoveredUrls.add(link);

      if (
        item.depth < limits.maxDepth &&
        !queued.has(link) &&
        !visited.has(link) &&
        queue.length + pages.length < limits.maxPages * 2
      ) {
        queued.add(link);
        queue.push({ url: link, depth: item.depth + 1 });
      }
    }
  }

  return {
    startUrl: startDecision.normalizedUrl,
    pages,
    failures,
    discoveredUrls: [...discoveredUrls].sort(),
  };
}
