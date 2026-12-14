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

export interface BlackboxAssessmentOptions extends CrawlOptions {
  readonly generatedAt?: string;
  readonly aiTriageProvider?: AiTriageProvider;
}

export interface BlackboxAssessmentResult {
  readonly crawl: CrawlResult;
  readonly report: BlackboxReport;
  readonly markdown: string;
  readonly sarif: SarifLog;
  readonly aiTriage?: AiTriageResult;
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
    ...(options.maxResponseBytes !== undefined && {
      maxResponseBytes: options.maxResponseBytes,
    }),
    ...(options.probeOptions !== undefined && { probeOptions: options.probeOptions }),
  };

  const crawl = await crawlTarget(startUrl, scope, crawlOptions, request);
  const aiTriage = options.aiTriageProvider
    ? await options.aiTriageProvider.analyze(crawl)
    : undefined;
  const report = createBlackboxReport(crawl, options.generatedAt, aiTriage);

  return {
    crawl,
    report,
    markdown: renderMarkdownReport(report),
    sarif: renderSarifReport(report),
    ...(aiTriage !== undefined && { aiTriage }),
  };
}
