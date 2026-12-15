import {
  crawlTarget,
  type CrawlOptions,
  type CrawlResult,
  type SafeRequest,
} from './crawler.js';
import type { BlackboxScope } from './scope.js';
import {
  createBlackboxReport,
  renderMarkdownReport,
  renderSarifReport,
  type BlackboxReport,
  type SarifLog,
} from './report.js';
import { safeHttpRequest } from './safe-http-client.js';
import type { AiTriageProvider, AiTriageResult } from './ai-triage.js';
import { probeReflectedMarkup } from './input-probes.js';
import { runBlackboxSecurityAgent, type BlackboxSecurityAgent } from './security-agent.js';

export interface BlackboxAssessmentOptions extends CrawlOptions {
  readonly generatedAt?: string;
  readonly aiTriageProvider?: AiTriageProvider;
  readonly localStorageInventory?: { readonly origin: string; readonly keyCount: number; readonly keys: readonly string[] };
  readonly browserCrawl?: CrawlResult;
  readonly probeReflections?: boolean;
  readonly agent?: BlackboxSecurityAgent;
}

export interface BlackboxAssessmentResult {
  readonly crawl: CrawlResult;
  readonly report: BlackboxReport;
  readonly markdown: string;
  readonly sarif: SarifLog;
  readonly aiTriage?: AiTriageResult;
  readonly aiTriageError?: string;
}

/**
 * Run the currently supported low-impact blackbox assessment:
 * bounded in-scope HTML discovery plus passive response-header observations.
 * This does not attempt exploitation and must not be represented as a full pentest.
 */
export async function runBlackboxAssessment(
  startUrl: string,
  scope: BlackboxScope,
  options: BlackboxAssessmentOptions = {},
  request: SafeRequest = safeHttpRequest,
): Promise<BlackboxAssessmentResult> {
  const crawlOptions: CrawlOptions = {
    ...(options.maxPages !== undefined && { maxPages: options.maxPages }),
    ...(options.maxDepth !== undefined && { maxDepth: options.maxDepth }),
    ...(options.timeoutMs !== undefined && { timeoutMs: options.timeoutMs }),
    ...(options.maxDurationMs !== undefined && { maxDurationMs: options.maxDurationMs }),
    ...(options.maxResponseBytes !== undefined && {
      maxResponseBytes: options.maxResponseBytes,
    }),
    ...(options.signal !== undefined && { signal: options.signal }),
    ...(options.probeOptions !== undefined && { probeOptions: options.probeOptions }),
    ...(options.discoverSitemaps !== undefined && { discoverSitemaps: options.discoverSitemaps }),
    ...(options.discoverScripts !== undefined && { discoverScripts: options.discoverScripts }),
    ...(options.discoverOpenApi !== undefined && { discoverOpenApi: options.discoverOpenApi }),
    ...(options.headers !== undefined && { headers: options.headers }),
    ...(options.cookies !== undefined && { cookies: options.cookies }),
  };

  const httpCrawl = await crawlTarget(startUrl, scope, crawlOptions, request);
  let crawl = options.browserCrawl === undefined
    ? httpCrawl
    : mergeCrawlResults(httpCrawl, options.browserCrawl);
  if (options.agent) {
    crawl = await runBlackboxSecurityAgent(crawl, scope, options.agent, {
      ...(options.timeoutMs !== undefined && { timeoutMs: options.timeoutMs }),
      minRequestIntervalMs: Math.max(1000, options.minRequestIntervalMs ?? 0),
      maxResponseBytes: Math.min(options.maxResponseBytes ?? 1_000_000, 256_000),
      ...(options.signal !== undefined && { signal: options.signal }),
      ...(options.headers !== undefined && { headers: options.headers }),
      ...(options.cookies !== undefined && { cookies: options.cookies }),
    }, request);
  }
  if (options.probeReflections) {
    crawl = await probeReflectedMarkup(crawl, scope, {
      ...(options.timeoutMs !== undefined && { timeoutMs: options.timeoutMs }),
      ...(options.minRequestIntervalMs !== undefined && { minRequestIntervalMs: options.minRequestIntervalMs }),
      maxResponseBytes: Math.min(options.maxResponseBytes ?? 1_000_000, 256_000),
      ...(options.signal !== undefined && { signal: options.signal }),
      ...(options.headers !== undefined && { headers: options.headers }),
      ...(options.cookies !== undefined && { cookies: options.cookies }),
    }, request);
  }
  let aiTriage: AiTriageResult | undefined;
  let aiTriageError: string | undefined;

  if (options.aiTriageProvider) {
    try {
      aiTriage = await options.aiTriageProvider.analyze(crawl);
    } catch (error) {
      aiTriageError = 'AI triage failed. Provider details are omitted to avoid exposing credentials or target-controlled data.';
    }
  }

  const report = createBlackboxReport(
    crawl,
    options.generatedAt,
    aiTriage,
    aiTriageError,
    options.localStorageInventory,
  );

  return {
    crawl,
    report,
    markdown: renderMarkdownReport(report),
    sarif: renderSarifReport(report),
    ...(aiTriage !== undefined && { aiTriage }),
    ...(aiTriageError !== undefined && { aiTriageError }),
  };
}

function mergeCrawlResults(httpCrawl: CrawlResult, browserCrawl: CrawlResult): CrawlResult {
  const pages = new Map(httpCrawl.pages.map(page => [page.url, page]));
  for (const browserPage of browserCrawl.pages) {
    const current = pages.get(browserPage.url);
    if (!current) {
      pages.set(browserPage.url, browserPage);
      continue;
    }
    const references = new Map(
      [...current.references, ...browserPage.references].map(reference => [
        `${reference.kind}\u0000${reference.method ?? ''}\u0000${reference.url}`,
        reference,
      ]),
    );
    pages.set(browserPage.url, {
      ...current,
      links: [...new Set([...current.links, ...browserPage.links])],
      references: [...references.values()],
    });
  }

  const failures = new Map(
    [...httpCrawl.failures, ...browserCrawl.failures].map(failure => [
      `${failure.url}\u0000${failure.code}`,
      failure,
    ]),
  );
  return {
    startUrl: httpCrawl.startUrl,
    pages: [...pages.values()],
    failures: [...failures.values()],
    discoveredUrls: [...new Set([...httpCrawl.discoveredUrls, ...browserCrawl.discoveredUrls])],
    sitemapUrls: httpCrawl.sitemapUrls,
    robotsDisallowedPaths: httpCrawl.robotsDisallowedPaths,
  };
}
