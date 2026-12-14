import type { BlackboxScope } from './scope.js';
import { validateTargetUrl } from './scope.js';
import { safeHttpRequest, type SafeHttpResponse } from './safe-http-client.js';
import { analyzeSecurityHeaders, type HeaderFinding } from './security-headers.js';
import { analyzeAllowedMethods } from './http-methods.js';
import { analyzeTransportSecurity } from './transport-security.js';
import { analyzePossibleSecretExposure } from './exposure-checks.js';

export interface CrawlOptions {
  readonly maxPages?: number;
  readonly maxDepth?: number;
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
  readonly probeOptions?: boolean;
  readonly discoverSitemaps?: boolean;
  readonly discoverScripts?: boolean;
  readonly headers?: Readonly<Record<string, string>>;
}

export type DiscoveredReferenceKind = 'navigation' | 'form' | 'script' | 'api-reference';

export interface DiscoveredReference {
  readonly url: string;
  readonly kind: DiscoveredReferenceKind;
  readonly method?: string;
  readonly parameters?: readonly string[];
}

export interface CrawledPage {
  readonly url: string;
  readonly statusCode: number;
  readonly depth: number;
  readonly contentType: string;
  readonly title?: string;
  readonly links: readonly string[];
  readonly references: readonly DiscoveredReference[];
  readonly allowedMethods?: readonly string[];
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
  readonly sitemapUrls: readonly string[];
  readonly robotsDisallowedPaths: readonly string[];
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
 * Extract passive references from HTML without executing scripts or loading assets.
 * Only ordinary anchor links are eligible for crawling; form actions and resource URLs
 * are recorded for inventory but never submitted or fetched automatically.
 */
function readAttribute(tag: string, attribute: string): string | undefined {
  const pattern = new RegExp(`\\b${attribute}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'iu');
  const match = pattern.exec(tag);
  const value = match?.[1] ?? match?.[2] ?? match?.[3];
  return value === undefined ? undefined : normalizeExtractedValue(value);
}

function resolveReference(
  raw: string | undefined,
  baseUrl: string,
  kind: DiscoveredReferenceKind,
  method?: string,
): DiscoveredReference | undefined {
  if (!raw || raw.startsWith('#')) return undefined;
  try {
    const url = new URL(raw, baseUrl);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return undefined;
    url.hash = '';
    return {
      url: url.toString(),
      kind,
      ...(method !== undefined && { method }),
    };
  } catch {
    return undefined;
  }
}


/** Parse common static JavaScript API call sites without evaluating the source. */
export function extractJavaScriptReferences(script: string, baseUrl: string): DiscoveredReference[] {
  const references = new Map<string, DiscoveredReference>();
  const add = (reference: DiscoveredReference | undefined): void => {
    if (!reference) return;
    const key = reference.kind + ':' + (reference.method ?? '') + ':' + reference.url;
    if (reference.kind === 'api-reference' && reference.method !== undefined) {
      references.delete(reference.kind + '::' + reference.url);
    }
    references.set(key, reference);
  };

  const apiPattern = /(["'])(\/(?:api(?:\/|$)|graphql(?:\/|$)|rest(?:\/|$)|v\d+\/)[^"'\s<>]*)\1/giu;
  for (const match of script.matchAll(apiPattern)) {
    add(resolveReference(match[2], baseUrl, 'api-reference'));
  }
  const fetchPattern = /\bfetch\s*\(\s*(['"])([^'"\r\n]+)\1(?:\s*,\s*([^)]{1,1000}))?/giu;
  for (const match of script.matchAll(fetchPattern)) {
    const raw = match[2] ?? '';
    const optionsText = match[3];
    const methodMatch = optionsText
      ? /\bmethod\s*:\s*(['"])(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\1/iu.exec(optionsText)
      : undefined;
    const method = optionsText === undefined ? 'GET' : methodMatch?.[2]?.toUpperCase();
    add(resolveReference(raw, baseUrl, 'api-reference', method));
  }
  for (const match of script.matchAll(/\baxios\.(get|post|put|patch|delete|head|options)\s*\(\s*(['"])([^'"\r\n]+)\2/giu)) {
    const raw = match[3] ?? '';
    if (!raw.includes('$' + '{')) add(resolveReference(raw, baseUrl, 'api-reference', (match[1] ?? 'GET').toUpperCase()));
  }
  for (const match of script.matchAll(/\.open\s*\(\s*(['"])(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\1\s*,\s*(['"])([^'"\r\n]+)\3/giu)) {
    const raw = match[4] ?? '';
    if (!raw.includes('$' + '{')) add(resolveReference(raw, baseUrl, 'api-reference', (match[2] ?? 'GET').toUpperCase()));
  }
  return [...references.values()];
}

/**
 * Extract a passive endpoint/resource inventory. Only navigation links are followed;
 * form actions and script/API references are recorded but never submitted or fetched here.
 */
export function extractHtmlReferences(html: string, baseUrl: string): DiscoveredReference[] {
  const references = new Map<string, DiscoveredReference>();
  const baseTag = /<base\b[^>]*>/iu.exec(html)?.[0];
  const effectiveBaseUrl = baseTag
    ? resolveReference(readAttribute(baseTag, 'href'), baseUrl, 'navigation')?.url ?? baseUrl
    : baseUrl;

  const add = (reference: DiscoveredReference | undefined): void => {
    if (!reference) return;
    const key = `${reference.kind}:${reference.method ?? ''}:${reference.url}`;
    if (reference.kind === 'api-reference' && reference.method !== undefined) {
      references.delete(`${reference.kind}::${reference.url}`);
    }
    references.set(key, reference);
  };

  for (const match of html.matchAll(/<a\b[^>]*>/giu)) {
    const tag = match[0];
    add(resolveReference(readAttribute(tag, 'href'), effectiveBaseUrl, 'navigation'));
  }

  for (const match of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form\s*>/giu)) {
    const tag = `<form ${match[1] ?? ''}>`;
    const method = (readAttribute(tag, 'method') ?? 'GET').toUpperCase();
    const reference = resolveReference(
      readAttribute(tag, 'action') ?? effectiveBaseUrl,
      effectiveBaseUrl,
      'form',
      method,
    );
    if (!reference) continue;

    const parameters = new Set<string>();
    for (const field of (match[2] ?? '').matchAll(/<(?:input|select|textarea)\b[^>]*>/giu)) {
      const name = readAttribute(field[0], 'name');
      if (name) parameters.add(name);
    }
    add({
      ...reference,
      ...(parameters.size > 0 && { parameters: [...parameters].sort() }),
    });
  }

  for (const match of html.matchAll(/<script\b[^>]*>/giu)) {
    add(resolveReference(readAttribute(match[0], 'src'), effectiveBaseUrl, 'script'));
  }

  for (const scriptMatch of html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/giu)) {
    for (const reference of extractJavaScriptReferences(scriptMatch[1] ?? '', effectiveBaseUrl)) {
      add(reference);
    }
  }

  return [...references.values()];
}

/** Backwards-compatible navigation-only extractor used by the crawler queue. */
export function extractHtmlLinks(html: string, baseUrl: string): string[] {
  return extractHtmlReferences(html, baseUrl)
    .filter(reference => reference.kind === 'navigation')
    .map(reference => reference.url);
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

function isRobotsDisallowed(pathname: string, rules: ReadonlySet<string>): boolean {
  return [...rules].some(rule => {
    const prefix = rule.split('*')[0]?.split('$')[0] ?? '';
    if (!prefix) return false;
    const normalized = prefix.length > 1 ? prefix.replace(/\/+$/u, '') : prefix;
    return pathname === normalized ||
      pathname.startsWith(normalized === '/' ? '/' : `${normalized}/`);
  });
}

function isPotentiallyStateChangingUrl(rawUrl: string): boolean {
  try {
    const url = new URL(rawUrl);
    const riskySegment = /(?:^|\/)(?:logout|logoff|signout|sign-out|delete|remove|revoke|unsubscribe|deactivate|destroy|checkout|purchase|transfer|payment|pay)(?:\/|$)/iu;
    if (riskySegment.test(url.pathname)) return true;
    for (const [key, value] of url.searchParams) {
      if (/^(?:action|operation|intent)$/iu.test(key) && /(?:logout|delete|remove|revoke|unsubscribe|deactivate|destroy|purchase|transfer|payment|pay)/iu.test(value)) return true;
    }
    return false;
  } catch {
    return true;
  }
}
function validateOptions(options: CrawlOptions): Required<CrawlOptions> {
  const normalized = {
    maxPages: options.maxPages ?? 25,
    maxDepth: options.maxDepth ?? 2,
    timeoutMs: options.timeoutMs ?? 10_000,
    maxResponseBytes: options.maxResponseBytes ?? 1_000_000,
    probeOptions: options.probeOptions ?? false,
    discoverSitemaps: options.discoverSitemaps ?? false,
    discoverScripts: options.discoverScripts ?? false,
    headers: options.headers ?? {},
  };

  if (
    !Number.isInteger(normalized.maxPages) ||
    normalized.maxPages < 1 ||
    normalized.maxPages > 100 ||
    !Number.isInteger(normalized.maxDepth) ||
    normalized.maxDepth < 0 ||
    normalized.maxDepth > 5 ||
    !Number.isSafeInteger(normalized.timeoutMs) ||
    normalized.timeoutMs < 1 ||
    normalized.timeoutMs > 120_000 ||
    typeof normalized.probeOptions !== 'boolean' ||
    typeof normalized.discoverSitemaps !== 'boolean' ||
    typeof normalized.discoverScripts !== 'boolean' ||
    normalized.headers === null || typeof normalized.headers !== 'object' || Array.isArray(normalized.headers) ||
    !Number.isSafeInteger(normalized.maxResponseBytes) ||
    normalized.maxResponseBytes < 1 ||
    normalized.maxResponseBytes > 10_000_000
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

  const hasAuthHeaders = Object.keys(limits.headers).length > 0;
  if (hasAuthHeaders && isPotentiallyStateChangingUrl(startDecision.normalizedUrl)) {
    throw new Error('Authenticated crawl blocked a potentially state-changing starting URL.');
  }

  const queue: QueueItem[] = [{ url: startDecision.normalizedUrl, depth: 0 }];
  const queued = new Set<string>([startDecision.normalizedUrl]);
  const visited = new Set<string>();
  const pages: CrawledPage[] = [];
  const failures: CrawlFailure[] = [];
  const discoveredUrls = new Set<string>();
  const sitemapUrls = new Set<string>();
  const robotsDisallowedPaths = new Set<string>();

  if (limits.discoverSitemaps) {
    const origin = new URL(startDecision.normalizedUrl).origin;
    const robotsUrl = new URL('/robots.txt', origin).toString();
    let sitemapCandidates: string[] = [];

    try {
      const robotsResponse = await request(robotsUrl, scope, {
        method: 'GET',
        timeoutMs: limits.timeoutMs,
        maxResponseBytes: Math.min(limits.maxResponseBytes, 256_000),
        maxRedirects: 2,
        headers: limits.headers,
      });
      const robotsText = robotsResponse.body.toString('utf8');
      for (const match of robotsText.matchAll(/^\s*disallow\s*:\s*(\/[^\s]*)\s*$/gimu)) {
        if (match[1]) robotsDisallowedPaths.add(match[1]);
      }
      sitemapCandidates = [...robotsText.matchAll(/^\s*sitemap\s*:\s*(\S+)\s*$/gimu)]
        .map(match => match[1] ?? '')
        .filter(Boolean)
        .slice(0, 3);
    } catch (error) {
      failures.push({
        url: robotsUrl,
        code: 'ROBOTS_FETCH_FAILED',
        message: error instanceof Error ? error.message : String(error),
      });
    }

    if (sitemapCandidates.length === 0) {
      sitemapCandidates = [new URL('/sitemap.xml', origin).toString()];
    }

    for (const candidate of sitemapCandidates.slice(0, 3)) {
      let resolvedSitemapUrl: string;
      try {
        resolvedSitemapUrl = new URL(candidate, origin).toString();
      } catch {
        continue;
      }
      const sitemapDecision = validateTargetUrl(resolvedSitemapUrl, scope);
      if (!sitemapDecision.allowed) continue;

      try {
        const sitemapResponse = await request(sitemapDecision.normalizedUrl, scope, {
          method: 'GET',
          timeoutMs: limits.timeoutMs,
          maxResponseBytes: Math.min(limits.maxResponseBytes, 1_000_000),
          maxRedirects: 2,
          headers: limits.headers,
        });
        const xml = sitemapResponse.body.toString('utf8');
        const locations = [...xml.matchAll(/<loc\b[^>]*>([\s\S]*?)<\/loc\s*>/giu)]
          .map(match => (match[1] ?? '').replace(/&amp;/giu, '&').trim())
          .filter(Boolean)
          .slice(0, 100);

        for (const location of locations) {
          try {
            const decision = validateTargetUrl(new URL(location, sitemapResponse.url).toString(), scope);
            if (!decision.allowed) continue;
            const url = decision.normalizedUrl;
            if (isRobotsDisallowed(new URL(url).pathname, robotsDisallowedPaths)) continue;
            if (hasAuthHeaders && isPotentiallyStateChangingUrl(url)) continue;
            sitemapUrls.add(url);
            discoveredUrls.add(url);
            if (limits.maxDepth >= 1 && !queued.has(url) && !visited.has(url) && queue.length < limits.maxPages * 2) {
              queued.add(url);
              queue.push({ url, depth: 1 });
            }
          } catch {
            // Ignore malformed or out-of-scope sitemap locations.
          }
        }
      } catch (error) {
        failures.push({
          url: sitemapDecision.normalizedUrl,
          code: 'SITEMAP_FETCH_FAILED',
          message: error instanceof Error ? error.message : String(error),
        });
      }
    }
  }

  let scriptsFetched = 0;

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
        headers: limits.headers,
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

    let allowedMethods: string[] | undefined;
    let methodFindings: HeaderFinding[] = [];

    if (limits.probeOptions) {
      try {
        const optionsResponse = await request(item.url, scope, {
          method: 'OPTIONS',
          timeoutMs: limits.timeoutMs,
          maxResponseBytes: limits.maxResponseBytes,
          maxRedirects: 3,
          headers: limits.headers,
        });
        const methodAnalysis = analyzeAllowedMethods(optionsResponse.headers);
        allowedMethods = methodAnalysis.methods;
        methodFindings = methodAnalysis.findings;
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        failures.push({
          url: item.url,
          code: 'OPTIONS_PROBE_FAILED',
          message,
        });
      }
    }

    const contentType = getHeaderValue(response.headers, 'content-type').toLowerCase();
    const bodyText = response.body.toString('utf8');
    const exposureFindings = analyzePossibleSecretExposure(bodyText, contentType);
    const isHtml = contentType.includes('text/html') ||
      contentType.includes('application/xhtml+xml');

    if (!isHtml) {
      pages.push({
        url: response.url,
        statusCode: response.statusCode,
        depth: item.depth,
        contentType,
        links: [],
        references: [],
        ...(allowedMethods !== undefined && { allowedMethods }),
        headerFindings: [
          ...analyzeSecurityHeaders(response.headers, {
            isHttps: new URL(response.url).protocol === 'https:',
          }),
          ...analyzeTransportSecurity(item.url, response.url),
          ...exposureFindings,
          ...methodFindings,
        ],
      });
      continue;
    }

    const html = bodyText;
    const references = extractHtmlReferences(html, response.url)
      .map(reference => {
        const decision = validateTargetUrl(reference.url, scope);
        if (!decision.allowed || isRobotsDisallowed(new URL(decision.normalizedUrl).pathname, robotsDisallowedPaths)) return undefined;
        if (hasAuthHeaders && isPotentiallyStateChangingUrl(decision.normalizedUrl)) return undefined;
        return {
          ...reference,
          url: decision.normalizedUrl,
        };
      })
      .filter((reference): reference is DiscoveredReference => reference !== undefined);

    if (limits.discoverScripts && scriptsFetched < 10) {
      const pageOrigin = new URL(response.url).origin;
      const scriptReferences = references.filter(reference => reference.kind === 'script');
      for (const scriptReference of scriptReferences) {
        if (scriptsFetched >= 10) break;
        const scriptUrl = new URL(scriptReference.url);
        if (scriptUrl.origin !== pageOrigin) continue;
        if (hasAuthHeaders && isPotentiallyStateChangingUrl(scriptReference.url)) continue;
        scriptsFetched++;
        try {
          const scriptResponse = await request(scriptReference.url, scope, {
            method: 'GET',
            timeoutMs: limits.timeoutMs,
            maxResponseBytes: Math.min(limits.maxResponseBytes, 256_000),
            maxRedirects: 2,
            headers: limits.headers,
          });
          const scriptContentType = getHeaderValue(scriptResponse.headers, 'content-type').toLowerCase();
          const finalUrl = new URL(scriptResponse.url);
          if (finalUrl.origin !== pageOrigin || !/(?:javascript|ecmascript)/iu.test(scriptContentType) && !/\.m?js(?:$|[?#])/iu.test(finalUrl.pathname)) {
            continue;
          }
          const staticReferences = extractJavaScriptReferences(scriptResponse.body.toString('utf8'), scriptResponse.url);
          for (const staticReference of staticReferences) {
            const decision = validateTargetUrl(staticReference.url, scope);
            if (!decision.allowed) continue;
            if (isRobotsDisallowed(new URL(decision.normalizedUrl).pathname, robotsDisallowedPaths)) continue;
            if (hasAuthHeaders && isPotentiallyStateChangingUrl(decision.normalizedUrl)) continue;
            references.push({ ...staticReference, url: decision.normalizedUrl });
          }
        } catch (error) {
          failures.push({
            url: scriptReference.url,
            code: 'SCRIPT_FETCH_FAILED',
            message: error instanceof Error ? error.message : String(error),
          });
        }
      }
    }

    const uniqueLinks = [...new Set(
      references
        .filter(reference => reference.kind === 'navigation')
        .map(reference => reference.url),
    )];
    const title = extractTitle(html);

    pages.push({
      url: response.url,
      statusCode: response.statusCode,
      depth: item.depth,
      contentType,
      ...(title !== undefined && { title }),
      links: uniqueLinks,
      references,
      ...(allowedMethods !== undefined && { allowedMethods }),
      headerFindings: [
        ...analyzeSecurityHeaders(response.headers, {
          isHttps: new URL(response.url).protocol === 'https:',
        }),
        ...analyzeTransportSecurity(item.url, response.url, references),
        ...exposureFindings,
        ...methodFindings,
      ],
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
    sitemapUrls: [...sitemapUrls].sort(),
    robotsDisallowedPaths: [...robotsDisallowedPaths].sort(),
  };
}
 + '{')) add(resolveReference(raw, baseUrl, 'api-reference', method));
  }
  for (const match of script.matchAll(/\baxios\.(get|post|put|patch|delete|head|options)\s*\(\s*(['"])([^'"\r\n]+)\2/giu)) {
    const raw = match[3] ?? '';
    if (!raw.includes('$' + '{')) add(resolveReference(raw, baseUrl, 'api-reference', (match[1] ?? 'GET').toUpperCase()));
  }
  for (const match of script.matchAll(/\.open\s*\(\s*(['"])(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\1\s*,\s*(['"])([^'"\r\n]+)\3/giu)) {
    const raw = match[4] ?? '';
    if (!raw.includes('$' + '{')) add(resolveReference(raw, baseUrl, 'api-reference', (match[2] ?? 'GET').toUpperCase()));
  }
  return [...references.values()];
}

/**
 * Extract a passive endpoint/resource inventory. Only navigation links are followed;
 * form actions and script/API references are recorded but never submitted or fetched here.
 */
export function extractHtmlReferences(html: string, baseUrl: string): DiscoveredReference[] {
  const references = new Map<string, DiscoveredReference>();
  const baseTag = /<base\b[^>]*>/iu.exec(html)?.[0];
  const effectiveBaseUrl = baseTag
    ? resolveReference(readAttribute(baseTag, 'href'), baseUrl, 'navigation')?.url ?? baseUrl
    : baseUrl;

  const add = (reference: DiscoveredReference | undefined): void => {
    if (!reference) return;
    const key = `${reference.kind}:${reference.method ?? ''}:${reference.url}`;
    if (reference.kind === 'api-reference' && reference.method !== undefined) {
      references.delete(`${reference.kind}::${reference.url}`);
    }
    references.set(key, reference);
  };

  for (const match of html.matchAll(/<a\b[^>]*>/giu)) {
    const tag = match[0];
    add(resolveReference(readAttribute(tag, 'href'), effectiveBaseUrl, 'navigation'));
  }

  for (const match of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form\s*>/giu)) {
    const tag = `<form ${match[1] ?? ''}>`;
    const method = (readAttribute(tag, 'method') ?? 'GET').toUpperCase();
    const reference = resolveReference(
      readAttribute(tag, 'action') ?? effectiveBaseUrl,
      effectiveBaseUrl,
      'form',
      method,
    );
    if (!reference) continue;

    const parameters = new Set<string>();
    for (const field of (match[2] ?? '').matchAll(/<(?:input|select|textarea)\b[^>]*>/giu)) {
      const name = readAttribute(field[0], 'name');
      if (name) parameters.add(name);
    }
    add({
      ...reference,
      ...(parameters.size > 0 && { parameters: [...parameters].sort() }),
    });
  }

  for (const match of html.matchAll(/<script\b[^>]*>/giu)) {
    add(resolveReference(readAttribute(match[0], 'src'), effectiveBaseUrl, 'script'));
  }

  for (const scriptMatch of html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/giu)) {
    for (const reference of extractJavaScriptReferences(scriptMatch[1] ?? '', effectiveBaseUrl)) {
      add(reference);
    }
  }

  return [...references.values()];
}

/** Backwards-compatible navigation-only extractor used by the crawler queue. */
export function extractHtmlLinks(html: string, baseUrl: string): string[] {
  return extractHtmlReferences(html, baseUrl)
    .filter(reference => reference.kind === 'navigation')
    .map(reference => reference.url);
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

function isRobotsDisallowed(pathname: string, rules: ReadonlySet<string>): boolean {
  return [...rules].some(rule => {
    const prefix = rule.split('*')[0]?.split('$')[0] ?? '';
    if (!prefix) return false;
    const normalized = prefix.length > 1 ? prefix.replace(/\/+$/u, '') : prefix;
    return pathname === normalized ||
      pathname.startsWith(normalized === '/' ? '/' : `${normalized}/`);
  });
}

function isPotentiallyStateChangingUrl(rawUrl: string): boolean {
  try {
    const url = new URL(rawUrl);
    const riskySegment = /(?:^|\/)(?:logout|logoff|signout|sign-out|delete|remove|revoke|unsubscribe|deactivate|destroy|checkout|purchase|transfer|payment|pay)(?:\/|$)/iu;
    if (riskySegment.test(url.pathname)) return true;
    for (const [key, value] of url.searchParams) {
      if (/^(?:action|operation|intent)$/iu.test(key) && /(?:logout|delete|remove|revoke|unsubscribe|deactivate|destroy|purchase|transfer|payment|pay)/iu.test(value)) return true;
    }
    return false;
  } catch {
    return true;
  }
}
function validateOptions(options: CrawlOptions): Required<CrawlOptions> {
  const normalized = {
    maxPages: options.maxPages ?? 25,
    maxDepth: options.maxDepth ?? 2,
    timeoutMs: options.timeoutMs ?? 10_000,
    maxResponseBytes: options.maxResponseBytes ?? 1_000_000,
    probeOptions: options.probeOptions ?? false,
    discoverSitemaps: options.discoverSitemaps ?? false,
    discoverScripts: options.discoverScripts ?? false,
    headers: options.headers ?? {},
  };

  if (
    !Number.isInteger(normalized.maxPages) ||
    normalized.maxPages < 1 ||
    normalized.maxPages > 100 ||
    !Number.isInteger(normalized.maxDepth) ||
    normalized.maxDepth < 0 ||
    normalized.maxDepth > 5 ||
    !Number.isSafeInteger(normalized.timeoutMs) ||
    normalized.timeoutMs < 1 ||
    normalized.timeoutMs > 120_000 ||
    typeof normalized.probeOptions !== 'boolean' ||
    typeof normalized.discoverSitemaps !== 'boolean' ||
    typeof normalized.discoverScripts !== 'boolean' ||
    normalized.headers === null || typeof normalized.headers !== 'object' || Array.isArray(normalized.headers) ||
    !Number.isSafeInteger(normalized.maxResponseBytes) ||
    normalized.maxResponseBytes < 1 ||
    normalized.maxResponseBytes > 10_000_000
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

  const hasAuthHeaders = Object.keys(limits.headers).length > 0;
  if (hasAuthHeaders && isPotentiallyStateChangingUrl(startDecision.normalizedUrl)) {
    throw new Error('Authenticated crawl blocked a potentially state-changing starting URL.');
  }

  const queue: QueueItem[] = [{ url: startDecision.normalizedUrl, depth: 0 }];
  const queued = new Set<string>([startDecision.normalizedUrl]);
  const visited = new Set<string>();
  const pages: CrawledPage[] = [];
  const failures: CrawlFailure[] = [];
  const discoveredUrls = new Set<string>();
  const sitemapUrls = new Set<string>();
  const robotsDisallowedPaths = new Set<string>();

  if (limits.discoverSitemaps) {
    const origin = new URL(startDecision.normalizedUrl).origin;
    const robotsUrl = new URL('/robots.txt', origin).toString();
    let sitemapCandidates: string[] = [];

    try {
      const robotsResponse = await request(robotsUrl, scope, {
        method: 'GET',
        timeoutMs: limits.timeoutMs,
        maxResponseBytes: Math.min(limits.maxResponseBytes, 256_000),
        maxRedirects: 2,
        headers: limits.headers,
      });
      const robotsText = robotsResponse.body.toString('utf8');
      for (const match of robotsText.matchAll(/^\s*disallow\s*:\s*(\/[^\s]*)\s*$/gimu)) {
        if (match[1]) robotsDisallowedPaths.add(match[1]);
      }
      sitemapCandidates = [...robotsText.matchAll(/^\s*sitemap\s*:\s*(\S+)\s*$/gimu)]
        .map(match => match[1] ?? '')
        .filter(Boolean)
        .slice(0, 3);
    } catch (error) {
      failures.push({
        url: robotsUrl,
        code: 'ROBOTS_FETCH_FAILED',
        message: error instanceof Error ? error.message : String(error),
      });
    }

    if (sitemapCandidates.length === 0) {
      sitemapCandidates = [new URL('/sitemap.xml', origin).toString()];
    }

    for (const candidate of sitemapCandidates.slice(0, 3)) {
      let resolvedSitemapUrl: string;
      try {
        resolvedSitemapUrl = new URL(candidate, origin).toString();
      } catch {
        continue;
      }
      const sitemapDecision = validateTargetUrl(resolvedSitemapUrl, scope);
      if (!sitemapDecision.allowed) continue;

      try {
        const sitemapResponse = await request(sitemapDecision.normalizedUrl, scope, {
          method: 'GET',
          timeoutMs: limits.timeoutMs,
          maxResponseBytes: Math.min(limits.maxResponseBytes, 1_000_000),
          maxRedirects: 2,
          headers: limits.headers,
        });
        const xml = sitemapResponse.body.toString('utf8');
        const locations = [...xml.matchAll(/<loc\b[^>]*>([\s\S]*?)<\/loc\s*>/giu)]
          .map(match => (match[1] ?? '').replace(/&amp;/giu, '&').trim())
          .filter(Boolean)
          .slice(0, 100);

        for (const location of locations) {
          try {
            const decision = validateTargetUrl(new URL(location, sitemapResponse.url).toString(), scope);
            if (!decision.allowed) continue;
            const url = decision.normalizedUrl;
            if (isRobotsDisallowed(new URL(url).pathname, robotsDisallowedPaths)) continue;
            if (hasAuthHeaders && isPotentiallyStateChangingUrl(url)) continue;
            sitemapUrls.add(url);
            discoveredUrls.add(url);
            if (limits.maxDepth >= 1 && !queued.has(url) && !visited.has(url) && queue.length < limits.maxPages * 2) {
              queued.add(url);
              queue.push({ url, depth: 1 });
            }
          } catch {
            // Ignore malformed or out-of-scope sitemap locations.
          }
        }
      } catch (error) {
        failures.push({
          url: sitemapDecision.normalizedUrl,
          code: 'SITEMAP_FETCH_FAILED',
          message: error instanceof Error ? error.message : String(error),
        });
      }
    }
  }

  let scriptsFetched = 0;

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
        headers: limits.headers,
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

    let allowedMethods: string[] | undefined;
    let methodFindings: HeaderFinding[] = [];

    if (limits.probeOptions) {
      try {
        const optionsResponse = await request(item.url, scope, {
          method: 'OPTIONS',
          timeoutMs: limits.timeoutMs,
          maxResponseBytes: limits.maxResponseBytes,
          maxRedirects: 3,
          headers: limits.headers,
        });
        const methodAnalysis = analyzeAllowedMethods(optionsResponse.headers);
        allowedMethods = methodAnalysis.methods;
        methodFindings = methodAnalysis.findings;
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        failures.push({
          url: item.url,
          code: 'OPTIONS_PROBE_FAILED',
          message,
        });
      }
    }

    const contentType = getHeaderValue(response.headers, 'content-type').toLowerCase();
    const bodyText = response.body.toString('utf8');
    const exposureFindings = analyzePossibleSecretExposure(bodyText, contentType);
    const isHtml = contentType.includes('text/html') ||
      contentType.includes('application/xhtml+xml');

    if (!isHtml) {
      pages.push({
        url: response.url,
        statusCode: response.statusCode,
        depth: item.depth,
        contentType,
        links: [],
        references: [],
        ...(allowedMethods !== undefined && { allowedMethods }),
        headerFindings: [
          ...analyzeSecurityHeaders(response.headers, {
            isHttps: new URL(response.url).protocol === 'https:',
          }),
          ...analyzeTransportSecurity(item.url, response.url),
          ...exposureFindings,
          ...methodFindings,
        ],
      });
      continue;
    }

    const html = bodyText;
    const references = extractHtmlReferences(html, response.url)
      .map(reference => {
        const decision = validateTargetUrl(reference.url, scope);
        if (!decision.allowed || isRobotsDisallowed(new URL(decision.normalizedUrl).pathname, robotsDisallowedPaths)) return undefined;
        if (hasAuthHeaders && isPotentiallyStateChangingUrl(decision.normalizedUrl)) return undefined;
        return {
          ...reference,
          url: decision.normalizedUrl,
        };
      })
      .filter((reference): reference is DiscoveredReference => reference !== undefined);

    if (limits.discoverScripts && scriptsFetched < 10) {
      const pageOrigin = new URL(response.url).origin;
      const scriptReferences = references.filter(reference => reference.kind === 'script');
      for (const scriptReference of scriptReferences) {
        if (scriptsFetched >= 10) break;
        const scriptUrl = new URL(scriptReference.url);
        if (scriptUrl.origin !== pageOrigin) continue;
        if (hasAuthHeaders && isPotentiallyStateChangingUrl(scriptReference.url)) continue;
        scriptsFetched++;
        try {
          const scriptResponse = await request(scriptReference.url, scope, {
            method: 'GET',
            timeoutMs: limits.timeoutMs,
            maxResponseBytes: Math.min(limits.maxResponseBytes, 256_000),
            maxRedirects: 2,
            headers: limits.headers,
          });
          const scriptContentType = getHeaderValue(scriptResponse.headers, 'content-type').toLowerCase();
          const finalUrl = new URL(scriptResponse.url);
          if (finalUrl.origin !== pageOrigin || !/(?:javascript|ecmascript)/iu.test(scriptContentType) && !/\.m?js(?:$|[?#])/iu.test(finalUrl.pathname)) {
            continue;
          }
          const staticReferences = extractJavaScriptReferences(scriptResponse.body.toString('utf8'), scriptResponse.url);
          for (const staticReference of staticReferences) {
            const decision = validateTargetUrl(staticReference.url, scope);
            if (!decision.allowed) continue;
            if (isRobotsDisallowed(new URL(decision.normalizedUrl).pathname, robotsDisallowedPaths)) continue;
            if (hasAuthHeaders && isPotentiallyStateChangingUrl(decision.normalizedUrl)) continue;
            references.push({ ...staticReference, url: decision.normalizedUrl });
          }
        } catch (error) {
          failures.push({
            url: scriptReference.url,
            code: 'SCRIPT_FETCH_FAILED',
            message: error instanceof Error ? error.message : String(error),
          });
        }
      }
    }

    const uniqueLinks = [...new Set(
      references
        .filter(reference => reference.kind === 'navigation')
        .map(reference => reference.url),
    )];
    const title = extractTitle(html);

    pages.push({
      url: response.url,
      statusCode: response.statusCode,
      depth: item.depth,
      contentType,
      ...(title !== undefined && { title }),
      links: uniqueLinks,
      references,
      ...(allowedMethods !== undefined && { allowedMethods }),
      headerFindings: [
        ...analyzeSecurityHeaders(response.headers, {
          isHttps: new URL(response.url).protocol === 'https:',
        }),
        ...analyzeTransportSecurity(item.url, response.url, references),
        ...exposureFindings,
        ...methodFindings,
      ],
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
    sitemapUrls: [...sitemapUrls].sort(),
    robotsDisallowedPaths: [...robotsDisallowedPaths].sort(),
  };
}
 + '{')) add(resolveReference(raw, baseUrl, 'api-reference', method));
  }
  for (const match of script.matchAll(/\baxios\.(get|post|put|patch|delete|head|options)\s*\(\s*(['"])([^'"\r\n]+)\2/giu)) {
    const raw = match[3] ?? '';
    if (!raw.includes('$' + '{')) add(resolveReference(raw, baseUrl, 'api-reference', (match[1] ?? 'GET').toUpperCase()));
  }
  for (const match of script.matchAll(/\.open\s*\(\s*(['"])(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\1\s*,\s*(['"])([^'"\r\n]+)\3/giu)) {
    const raw = match[4] ?? '';
    if (!raw.includes('$' + '{')) add(resolveReference(raw, baseUrl, 'api-reference', (match[2] ?? 'GET').toUpperCase()));
  }
  return [...references.values()];
}

/**
 * Extract a passive endpoint/resource inventory. Only navigation links are followed;
 * form actions and script/API references are recorded but never submitted or fetched here.
 */
export function extractHtmlReferences(html: string, baseUrl: string): DiscoveredReference[] {
  const references = new Map<string, DiscoveredReference>();
  const baseTag = /<base\b[^>]*>/iu.exec(html)?.[0];
  const effectiveBaseUrl = baseTag
    ? resolveReference(readAttribute(baseTag, 'href'), baseUrl, 'navigation')?.url ?? baseUrl
    : baseUrl;

  const add = (reference: DiscoveredReference | undefined): void => {
    if (!reference) return;
    const key = `${reference.kind}:${reference.method ?? ''}:${reference.url}`;
    if (reference.kind === 'api-reference' && reference.method !== undefined) {
      references.delete(`${reference.kind}::${reference.url}`);
    }
    references.set(key, reference);
  };

  for (const match of html.matchAll(/<a\b[^>]*>/giu)) {
    const tag = match[0];
    add(resolveReference(readAttribute(tag, 'href'), effectiveBaseUrl, 'navigation'));
  }

  for (const match of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form\s*>/giu)) {
    const tag = `<form ${match[1] ?? ''}>`;
    const method = (readAttribute(tag, 'method') ?? 'GET').toUpperCase();
    const reference = resolveReference(
      readAttribute(tag, 'action') ?? effectiveBaseUrl,
      effectiveBaseUrl,
      'form',
      method,
    );
    if (!reference) continue;

    const parameters = new Set<string>();
    for (const field of (match[2] ?? '').matchAll(/<(?:input|select|textarea)\b[^>]*>/giu)) {
      const name = readAttribute(field[0], 'name');
      if (name) parameters.add(name);
    }
    add({
      ...reference,
      ...(parameters.size > 0 && { parameters: [...parameters].sort() }),
    });
  }

  for (const match of html.matchAll(/<script\b[^>]*>/giu)) {
    add(resolveReference(readAttribute(match[0], 'src'), effectiveBaseUrl, 'script'));
  }

  for (const scriptMatch of html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/giu)) {
    for (const reference of extractJavaScriptReferences(scriptMatch[1] ?? '', effectiveBaseUrl)) {
      add(reference);
    }
  }

  return [...references.values()];
}

/** Backwards-compatible navigation-only extractor used by the crawler queue. */
export function extractHtmlLinks(html: string, baseUrl: string): string[] {
  return extractHtmlReferences(html, baseUrl)
    .filter(reference => reference.kind === 'navigation')
    .map(reference => reference.url);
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

function isRobotsDisallowed(pathname: string, rules: ReadonlySet<string>): boolean {
  return [...rules].some(rule => {
    const prefix = rule.split('*')[0]?.split('$')[0] ?? '';
    if (!prefix) return false;
    const normalized = prefix.length > 1 ? prefix.replace(/\/+$/u, '') : prefix;
    return pathname === normalized ||
      pathname.startsWith(normalized === '/' ? '/' : `${normalized}/`);
  });
}

function isPotentiallyStateChangingUrl(rawUrl: string): boolean {
  try {
    const url = new URL(rawUrl);
    const riskySegment = /(?:^|\/)(?:logout|logoff|signout|sign-out|delete|remove|revoke|unsubscribe|deactivate|destroy|checkout|purchase|transfer|payment|pay)(?:\/|$)/iu;
    if (riskySegment.test(url.pathname)) return true;
    for (const [key, value] of url.searchParams) {
      if (/^(?:action|operation|intent)$/iu.test(key) && /(?:logout|delete|remove|revoke|unsubscribe|deactivate|destroy|purchase|transfer|payment|pay)/iu.test(value)) return true;
    }
    return false;
  } catch {
    return true;
  }
}
function validateOptions(options: CrawlOptions): Required<CrawlOptions> {
  const normalized = {
    maxPages: options.maxPages ?? 25,
    maxDepth: options.maxDepth ?? 2,
    timeoutMs: options.timeoutMs ?? 10_000,
    maxResponseBytes: options.maxResponseBytes ?? 1_000_000,
    probeOptions: options.probeOptions ?? false,
    discoverSitemaps: options.discoverSitemaps ?? false,
    discoverScripts: options.discoverScripts ?? false,
    headers: options.headers ?? {},
  };

  if (
    !Number.isInteger(normalized.maxPages) ||
    normalized.maxPages < 1 ||
    normalized.maxPages > 100 ||
    !Number.isInteger(normalized.maxDepth) ||
    normalized.maxDepth < 0 ||
    normalized.maxDepth > 5 ||
    !Number.isSafeInteger(normalized.timeoutMs) ||
    normalized.timeoutMs < 1 ||
    normalized.timeoutMs > 120_000 ||
    typeof normalized.probeOptions !== 'boolean' ||
    typeof normalized.discoverSitemaps !== 'boolean' ||
    typeof normalized.discoverScripts !== 'boolean' ||
    normalized.headers === null || typeof normalized.headers !== 'object' || Array.isArray(normalized.headers) ||
    !Number.isSafeInteger(normalized.maxResponseBytes) ||
    normalized.maxResponseBytes < 1 ||
    normalized.maxResponseBytes > 10_000_000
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

  const hasAuthHeaders = Object.keys(limits.headers).length > 0;
  if (hasAuthHeaders && isPotentiallyStateChangingUrl(startDecision.normalizedUrl)) {
    throw new Error('Authenticated crawl blocked a potentially state-changing starting URL.');
  }

  const queue: QueueItem[] = [{ url: startDecision.normalizedUrl, depth: 0 }];
  const queued = new Set<string>([startDecision.normalizedUrl]);
  const visited = new Set<string>();
  const pages: CrawledPage[] = [];
  const failures: CrawlFailure[] = [];
  const discoveredUrls = new Set<string>();
  const sitemapUrls = new Set<string>();
  const robotsDisallowedPaths = new Set<string>();

  if (limits.discoverSitemaps) {
    const origin = new URL(startDecision.normalizedUrl).origin;
    const robotsUrl = new URL('/robots.txt', origin).toString();
    let sitemapCandidates: string[] = [];

    try {
      const robotsResponse = await request(robotsUrl, scope, {
        method: 'GET',
        timeoutMs: limits.timeoutMs,
        maxResponseBytes: Math.min(limits.maxResponseBytes, 256_000),
        maxRedirects: 2,
        headers: limits.headers,
      });
      const robotsText = robotsResponse.body.toString('utf8');
      for (const match of robotsText.matchAll(/^\s*disallow\s*:\s*(\/[^\s]*)\s*$/gimu)) {
        if (match[1]) robotsDisallowedPaths.add(match[1]);
      }
      sitemapCandidates = [...robotsText.matchAll(/^\s*sitemap\s*:\s*(\S+)\s*$/gimu)]
        .map(match => match[1] ?? '')
        .filter(Boolean)
        .slice(0, 3);
    } catch (error) {
      failures.push({
        url: robotsUrl,
        code: 'ROBOTS_FETCH_FAILED',
        message: error instanceof Error ? error.message : String(error),
      });
    }

    if (sitemapCandidates.length === 0) {
      sitemapCandidates = [new URL('/sitemap.xml', origin).toString()];
    }

    for (const candidate of sitemapCandidates.slice(0, 3)) {
      let resolvedSitemapUrl: string;
      try {
        resolvedSitemapUrl = new URL(candidate, origin).toString();
      } catch {
        continue;
      }
      const sitemapDecision = validateTargetUrl(resolvedSitemapUrl, scope);
      if (!sitemapDecision.allowed) continue;

      try {
        const sitemapResponse = await request(sitemapDecision.normalizedUrl, scope, {
          method: 'GET',
          timeoutMs: limits.timeoutMs,
          maxResponseBytes: Math.min(limits.maxResponseBytes, 1_000_000),
          maxRedirects: 2,
          headers: limits.headers,
        });
        const xml = sitemapResponse.body.toString('utf8');
        const locations = [...xml.matchAll(/<loc\b[^>]*>([\s\S]*?)<\/loc\s*>/giu)]
          .map(match => (match[1] ?? '').replace(/&amp;/giu, '&').trim())
          .filter(Boolean)
          .slice(0, 100);

        for (const location of locations) {
          try {
            const decision = validateTargetUrl(new URL(location, sitemapResponse.url).toString(), scope);
            if (!decision.allowed) continue;
            const url = decision.normalizedUrl;
            if (isRobotsDisallowed(new URL(url).pathname, robotsDisallowedPaths)) continue;
            if (hasAuthHeaders && isPotentiallyStateChangingUrl(url)) continue;
            sitemapUrls.add(url);
            discoveredUrls.add(url);
            if (limits.maxDepth >= 1 && !queued.has(url) && !visited.has(url) && queue.length < limits.maxPages * 2) {
              queued.add(url);
              queue.push({ url, depth: 1 });
            }
          } catch {
            // Ignore malformed or out-of-scope sitemap locations.
          }
        }
      } catch (error) {
        failures.push({
          url: sitemapDecision.normalizedUrl,
          code: 'SITEMAP_FETCH_FAILED',
          message: error instanceof Error ? error.message : String(error),
        });
      }
    }
  }

  let scriptsFetched = 0;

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
        headers: limits.headers,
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

    let allowedMethods: string[] | undefined;
    let methodFindings: HeaderFinding[] = [];

    if (limits.probeOptions) {
      try {
        const optionsResponse = await request(item.url, scope, {
          method: 'OPTIONS',
          timeoutMs: limits.timeoutMs,
          maxResponseBytes: limits.maxResponseBytes,
          maxRedirects: 3,
          headers: limits.headers,
        });
        const methodAnalysis = analyzeAllowedMethods(optionsResponse.headers);
        allowedMethods = methodAnalysis.methods;
        methodFindings = methodAnalysis.findings;
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        failures.push({
          url: item.url,
          code: 'OPTIONS_PROBE_FAILED',
          message,
        });
      }
    }

    const contentType = getHeaderValue(response.headers, 'content-type').toLowerCase();
    const bodyText = response.body.toString('utf8');
    const exposureFindings = analyzePossibleSecretExposure(bodyText, contentType);
    const isHtml = contentType.includes('text/html') ||
      contentType.includes('application/xhtml+xml');

    if (!isHtml) {
      pages.push({
        url: response.url,
        statusCode: response.statusCode,
        depth: item.depth,
        contentType,
        links: [],
        references: [],
        ...(allowedMethods !== undefined && { allowedMethods }),
        headerFindings: [
          ...analyzeSecurityHeaders(response.headers, {
            isHttps: new URL(response.url).protocol === 'https:',
          }),
          ...analyzeTransportSecurity(item.url, response.url),
          ...exposureFindings,
          ...methodFindings,
        ],
      });
      continue;
    }

    const html = bodyText;
    const references = extractHtmlReferences(html, response.url)
      .map(reference => {
        const decision = validateTargetUrl(reference.url, scope);
        if (!decision.allowed || isRobotsDisallowed(new URL(decision.normalizedUrl).pathname, robotsDisallowedPaths)) return undefined;
        if (hasAuthHeaders && isPotentiallyStateChangingUrl(decision.normalizedUrl)) return undefined;
        return {
          ...reference,
          url: decision.normalizedUrl,
        };
      })
      .filter((reference): reference is DiscoveredReference => reference !== undefined);

    if (limits.discoverScripts && scriptsFetched < 10) {
      const pageOrigin = new URL(response.url).origin;
      const scriptReferences = references.filter(reference => reference.kind === 'script');
      for (const scriptReference of scriptReferences) {
        if (scriptsFetched >= 10) break;
        const scriptUrl = new URL(scriptReference.url);
        if (scriptUrl.origin !== pageOrigin) continue;
        if (hasAuthHeaders && isPotentiallyStateChangingUrl(scriptReference.url)) continue;
        scriptsFetched++;
        try {
          const scriptResponse = await request(scriptReference.url, scope, {
            method: 'GET',
            timeoutMs: limits.timeoutMs,
            maxResponseBytes: Math.min(limits.maxResponseBytes, 256_000),
            maxRedirects: 2,
            headers: limits.headers,
          });
          const scriptContentType = getHeaderValue(scriptResponse.headers, 'content-type').toLowerCase();
          const finalUrl = new URL(scriptResponse.url);
          if (finalUrl.origin !== pageOrigin || !/(?:javascript|ecmascript)/iu.test(scriptContentType) && !/\.m?js(?:$|[?#])/iu.test(finalUrl.pathname)) {
            continue;
          }
          const staticReferences = extractJavaScriptReferences(scriptResponse.body.toString('utf8'), scriptResponse.url);
          for (const staticReference of staticReferences) {
            const decision = validateTargetUrl(staticReference.url, scope);
            if (!decision.allowed) continue;
            if (isRobotsDisallowed(new URL(decision.normalizedUrl).pathname, robotsDisallowedPaths)) continue;
            if (hasAuthHeaders && isPotentiallyStateChangingUrl(decision.normalizedUrl)) continue;
            references.push({ ...staticReference, url: decision.normalizedUrl });
          }
        } catch (error) {
          failures.push({
            url: scriptReference.url,
            code: 'SCRIPT_FETCH_FAILED',
            message: error instanceof Error ? error.message : String(error),
          });
        }
      }
    }

    const uniqueLinks = [...new Set(
      references
        .filter(reference => reference.kind === 'navigation')
        .map(reference => reference.url),
    )];
    const title = extractTitle(html);

    pages.push({
      url: response.url,
      statusCode: response.statusCode,
      depth: item.depth,
      contentType,
      ...(title !== undefined && { title }),
      links: uniqueLinks,
      references,
      ...(allowedMethods !== undefined && { allowedMethods }),
      headerFindings: [
        ...analyzeSecurityHeaders(response.headers, {
          isHttps: new URL(response.url).protocol === 'https:',
        }),
        ...analyzeTransportSecurity(item.url, response.url, references),
        ...exposureFindings,
        ...methodFindings,
      ],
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
    sitemapUrls: [...sitemapUrls].sort(),
    robotsDisallowedPaths: [...robotsDisallowedPaths].sort(),
  };
}
 + '{')) add(resolveReference(raw, baseUrl, 'api-reference', method));
  }
  for (const match of script.matchAll(/\baxios\.(get|post|put|patch|delete|head|options)\s*\(\s*(['"])([^'"\r\n]+)\2/giu)) {
    const raw = match[3] ?? '';
    if (!raw.includes('$' + '{')) add(resolveReference(raw, baseUrl, 'api-reference', (match[1] ?? 'GET').toUpperCase()));
  }
  for (const match of script.matchAll(/\.open\s*\(\s*(['"])(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\1\s*,\s*(['"])([^'"\r\n]+)\3/giu)) {
    const raw = match[4] ?? '';
    if (!raw.includes('$' + '{')) add(resolveReference(raw, baseUrl, 'api-reference', (match[2] ?? 'GET').toUpperCase()));
  }
  return [...references.values()];
}

/**
 * Extract a passive endpoint/resource inventory. Only navigation links are followed;
 * form actions and script/API references are recorded but never submitted or fetched here.
 */
export function extractHtmlReferences(html: string, baseUrl: string): DiscoveredReference[] {
  const references = new Map<string, DiscoveredReference>();
  const baseTag = /<base\b[^>]*>/iu.exec(html)?.[0];
  const effectiveBaseUrl = baseTag
    ? resolveReference(readAttribute(baseTag, 'href'), baseUrl, 'navigation')?.url ?? baseUrl
    : baseUrl;

  const add = (reference: DiscoveredReference | undefined): void => {
    if (!reference) return;
    const key = `${reference.kind}:${reference.method ?? ''}:${reference.url}`;
    if (reference.kind === 'api-reference' && reference.method !== undefined) {
      references.delete(`${reference.kind}::${reference.url}`);
    }
    references.set(key, reference);
  };

  for (const match of html.matchAll(/<a\b[^>]*>/giu)) {
    const tag = match[0];
    add(resolveReference(readAttribute(tag, 'href'), effectiveBaseUrl, 'navigation'));
  }

  for (const match of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form\s*>/giu)) {
    const tag = `<form ${match[1] ?? ''}>`;
    const method = (readAttribute(tag, 'method') ?? 'GET').toUpperCase();
    const reference = resolveReference(
      readAttribute(tag, 'action') ?? effectiveBaseUrl,
      effectiveBaseUrl,
      'form',
      method,
    );
    if (!reference) continue;

    const parameters = new Set<string>();
    for (const field of (match[2] ?? '').matchAll(/<(?:input|select|textarea)\b[^>]*>/giu)) {
      const name = readAttribute(field[0], 'name');
      if (name) parameters.add(name);
    }
    add({
      ...reference,
      ...(parameters.size > 0 && { parameters: [...parameters].sort() }),
    });
  }

  for (const match of html.matchAll(/<script\b[^>]*>/giu)) {
    add(resolveReference(readAttribute(match[0], 'src'), effectiveBaseUrl, 'script'));
  }

  for (const scriptMatch of html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/giu)) {
    for (const reference of extractJavaScriptReferences(scriptMatch[1] ?? '', effectiveBaseUrl)) {
      add(reference);
    }
  }

  return [...references.values()];
}

/** Backwards-compatible navigation-only extractor used by the crawler queue. */
export function extractHtmlLinks(html: string, baseUrl: string): string[] {
  return extractHtmlReferences(html, baseUrl)
    .filter(reference => reference.kind === 'navigation')
    .map(reference => reference.url);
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

function isRobotsDisallowed(pathname: string, rules: ReadonlySet<string>): boolean {
  return [...rules].some(rule => {
    const prefix = rule.split('*')[0]?.split('$')[0] ?? '';
    if (!prefix) return false;
    const normalized = prefix.length > 1 ? prefix.replace(/\/+$/u, '') : prefix;
    return pathname === normalized ||
      pathname.startsWith(normalized === '/' ? '/' : `${normalized}/`);
  });
}

function isPotentiallyStateChangingUrl(rawUrl: string): boolean {
  try {
    const url = new URL(rawUrl);
    const riskySegment = /(?:^|\/)(?:logout|logoff|signout|sign-out|delete|remove|revoke|unsubscribe|deactivate|destroy|checkout|purchase|transfer|payment|pay)(?:\/|$)/iu;
    if (riskySegment.test(url.pathname)) return true;
    for (const [key, value] of url.searchParams) {
      if (/^(?:action|operation|intent)$/iu.test(key) && /(?:logout|delete|remove|revoke|unsubscribe|deactivate|destroy|purchase|transfer|payment|pay)/iu.test(value)) return true;
    }
    return false;
  } catch {
    return true;
  }
}
function validateOptions(options: CrawlOptions): Required<CrawlOptions> {
  const normalized = {
    maxPages: options.maxPages ?? 25,
    maxDepth: options.maxDepth ?? 2,
    timeoutMs: options.timeoutMs ?? 10_000,
    maxResponseBytes: options.maxResponseBytes ?? 1_000_000,
    probeOptions: options.probeOptions ?? false,
    discoverSitemaps: options.discoverSitemaps ?? false,
    discoverScripts: options.discoverScripts ?? false,
    headers: options.headers ?? {},
  };

  if (
    !Number.isInteger(normalized.maxPages) ||
    normalized.maxPages < 1 ||
    normalized.maxPages > 100 ||
    !Number.isInteger(normalized.maxDepth) ||
    normalized.maxDepth < 0 ||
    normalized.maxDepth > 5 ||
    !Number.isSafeInteger(normalized.timeoutMs) ||
    normalized.timeoutMs < 1 ||
    normalized.timeoutMs > 120_000 ||
    typeof normalized.probeOptions !== 'boolean' ||
    typeof normalized.discoverSitemaps !== 'boolean' ||
    typeof normalized.discoverScripts !== 'boolean' ||
    normalized.headers === null || typeof normalized.headers !== 'object' || Array.isArray(normalized.headers) ||
    !Number.isSafeInteger(normalized.maxResponseBytes) ||
    normalized.maxResponseBytes < 1 ||
    normalized.maxResponseBytes > 10_000_000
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

  const hasAuthHeaders = Object.keys(limits.headers).length > 0;
  if (hasAuthHeaders && isPotentiallyStateChangingUrl(startDecision.normalizedUrl)) {
    throw new Error('Authenticated crawl blocked a potentially state-changing starting URL.');
  }

  const queue: QueueItem[] = [{ url: startDecision.normalizedUrl, depth: 0 }];
  const queued = new Set<string>([startDecision.normalizedUrl]);
  const visited = new Set<string>();
  const pages: CrawledPage[] = [];
  const failures: CrawlFailure[] = [];
  const discoveredUrls = new Set<string>();
  const sitemapUrls = new Set<string>();
  const robotsDisallowedPaths = new Set<string>();

  if (limits.discoverSitemaps) {
    const origin = new URL(startDecision.normalizedUrl).origin;
    const robotsUrl = new URL('/robots.txt', origin).toString();
    let sitemapCandidates: string[] = [];

    try {
      const robotsResponse = await request(robotsUrl, scope, {
        method: 'GET',
        timeoutMs: limits.timeoutMs,
        maxResponseBytes: Math.min(limits.maxResponseBytes, 256_000),
        maxRedirects: 2,
        headers: limits.headers,
      });
      const robotsText = robotsResponse.body.toString('utf8');
      for (const match of robotsText.matchAll(/^\s*disallow\s*:\s*(\/[^\s]*)\s*$/gimu)) {
        if (match[1]) robotsDisallowedPaths.add(match[1]);
      }
      sitemapCandidates = [...robotsText.matchAll(/^\s*sitemap\s*:\s*(\S+)\s*$/gimu)]
        .map(match => match[1] ?? '')
        .filter(Boolean)
        .slice(0, 3);
    } catch (error) {
      failures.push({
        url: robotsUrl,
        code: 'ROBOTS_FETCH_FAILED',
        message: error instanceof Error ? error.message : String(error),
      });
    }

    if (sitemapCandidates.length === 0) {
      sitemapCandidates = [new URL('/sitemap.xml', origin).toString()];
    }

    for (const candidate of sitemapCandidates.slice(0, 3)) {
      let resolvedSitemapUrl: string;
      try {
        resolvedSitemapUrl = new URL(candidate, origin).toString();
      } catch {
        continue;
      }
      const sitemapDecision = validateTargetUrl(resolvedSitemapUrl, scope);
      if (!sitemapDecision.allowed) continue;

      try {
        const sitemapResponse = await request(sitemapDecision.normalizedUrl, scope, {
          method: 'GET',
          timeoutMs: limits.timeoutMs,
          maxResponseBytes: Math.min(limits.maxResponseBytes, 1_000_000),
          maxRedirects: 2,
          headers: limits.headers,
        });
        const xml = sitemapResponse.body.toString('utf8');
        const locations = [...xml.matchAll(/<loc\b[^>]*>([\s\S]*?)<\/loc\s*>/giu)]
          .map(match => (match[1] ?? '').replace(/&amp;/giu, '&').trim())
          .filter(Boolean)
          .slice(0, 100);

        for (const location of locations) {
          try {
            const decision = validateTargetUrl(new URL(location, sitemapResponse.url).toString(), scope);
            if (!decision.allowed) continue;
            const url = decision.normalizedUrl;
            if (isRobotsDisallowed(new URL(url).pathname, robotsDisallowedPaths)) continue;
            if (hasAuthHeaders && isPotentiallyStateChangingUrl(url)) continue;
            sitemapUrls.add(url);
            discoveredUrls.add(url);
            if (limits.maxDepth >= 1 && !queued.has(url) && !visited.has(url) && queue.length < limits.maxPages * 2) {
              queued.add(url);
              queue.push({ url, depth: 1 });
            }
          } catch {
            // Ignore malformed or out-of-scope sitemap locations.
          }
        }
      } catch (error) {
        failures.push({
          url: sitemapDecision.normalizedUrl,
          code: 'SITEMAP_FETCH_FAILED',
          message: error instanceof Error ? error.message : String(error),
        });
      }
    }
  }

  let scriptsFetched = 0;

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
        headers: limits.headers,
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

    let allowedMethods: string[] | undefined;
    let methodFindings: HeaderFinding[] = [];

    if (limits.probeOptions) {
      try {
        const optionsResponse = await request(item.url, scope, {
          method: 'OPTIONS',
          timeoutMs: limits.timeoutMs,
          maxResponseBytes: limits.maxResponseBytes,
          maxRedirects: 3,
          headers: limits.headers,
        });
        const methodAnalysis = analyzeAllowedMethods(optionsResponse.headers);
        allowedMethods = methodAnalysis.methods;
        methodFindings = methodAnalysis.findings;
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        failures.push({
          url: item.url,
          code: 'OPTIONS_PROBE_FAILED',
          message,
        });
      }
    }

    const contentType = getHeaderValue(response.headers, 'content-type').toLowerCase();
    const bodyText = response.body.toString('utf8');
    const exposureFindings = analyzePossibleSecretExposure(bodyText, contentType);
    const isHtml = contentType.includes('text/html') ||
      contentType.includes('application/xhtml+xml');

    if (!isHtml) {
      pages.push({
        url: response.url,
        statusCode: response.statusCode,
        depth: item.depth,
        contentType,
        links: [],
        references: [],
        ...(allowedMethods !== undefined && { allowedMethods }),
        headerFindings: [
          ...analyzeSecurityHeaders(response.headers, {
            isHttps: new URL(response.url).protocol === 'https:',
          }),
          ...analyzeTransportSecurity(item.url, response.url),
          ...exposureFindings,
          ...methodFindings,
        ],
      });
      continue;
    }

    const html = bodyText;
    const references = extractHtmlReferences(html, response.url)
      .map(reference => {
        const decision = validateTargetUrl(reference.url, scope);
        if (!decision.allowed || isRobotsDisallowed(new URL(decision.normalizedUrl).pathname, robotsDisallowedPaths)) return undefined;
        if (hasAuthHeaders && isPotentiallyStateChangingUrl(decision.normalizedUrl)) return undefined;
        return {
          ...reference,
          url: decision.normalizedUrl,
        };
      })
      .filter((reference): reference is DiscoveredReference => reference !== undefined);

    if (limits.discoverScripts && scriptsFetched < 10) {
      const pageOrigin = new URL(response.url).origin;
      const scriptReferences = references.filter(reference => reference.kind === 'script');
      for (const scriptReference of scriptReferences) {
        if (scriptsFetched >= 10) break;
        const scriptUrl = new URL(scriptReference.url);
        if (scriptUrl.origin !== pageOrigin) continue;
        if (hasAuthHeaders && isPotentiallyStateChangingUrl(scriptReference.url)) continue;
        scriptsFetched++;
        try {
          const scriptResponse = await request(scriptReference.url, scope, {
            method: 'GET',
            timeoutMs: limits.timeoutMs,
            maxResponseBytes: Math.min(limits.maxResponseBytes, 256_000),
            maxRedirects: 2,
            headers: limits.headers,
          });
          const scriptContentType = getHeaderValue(scriptResponse.headers, 'content-type').toLowerCase();
          const finalUrl = new URL(scriptResponse.url);
          if (finalUrl.origin !== pageOrigin || !/(?:javascript|ecmascript)/iu.test(scriptContentType) && !/\.m?js(?:$|[?#])/iu.test(finalUrl.pathname)) {
            continue;
          }
          const staticReferences = extractJavaScriptReferences(scriptResponse.body.toString('utf8'), scriptResponse.url);
          for (const staticReference of staticReferences) {
            const decision = validateTargetUrl(staticReference.url, scope);
            if (!decision.allowed) continue;
            if (isRobotsDisallowed(new URL(decision.normalizedUrl).pathname, robotsDisallowedPaths)) continue;
            if (hasAuthHeaders && isPotentiallyStateChangingUrl(decision.normalizedUrl)) continue;
            references.push({ ...staticReference, url: decision.normalizedUrl });
          }
        } catch (error) {
          failures.push({
            url: scriptReference.url,
            code: 'SCRIPT_FETCH_FAILED',
            message: error instanceof Error ? error.message : String(error),
          });
        }
      }
    }

    const uniqueLinks = [...new Set(
      references
        .filter(reference => reference.kind === 'navigation')
        .map(reference => reference.url),
    )];
    const title = extractTitle(html);

    pages.push({
      url: response.url,
      statusCode: response.statusCode,
      depth: item.depth,
      contentType,
      ...(title !== undefined && { title }),
      links: uniqueLinks,
      references,
      ...(allowedMethods !== undefined && { allowedMethods }),
      headerFindings: [
        ...analyzeSecurityHeaders(response.headers, {
          isHttps: new URL(response.url).protocol === 'https:',
        }),
        ...analyzeTransportSecurity(item.url, response.url, references),
        ...exposureFindings,
        ...methodFindings,
      ],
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
    sitemapUrls: [...sitemapUrls].sort(),
    robotsDisallowedPaths: [...robotsDisallowedPaths].sort(),
  };
}
