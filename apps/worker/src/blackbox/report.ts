import type { CrawlResult } from './crawler.js';
import { looksSecretShaped } from '../audit/safe-fields.js';
import type { HeaderFinding, HeaderFindingSeverity } from './security-headers.js';
import type { AiTriageResult } from './ai-triage.js';
import { analyzeParameterInventory, sanitizeParameterName, type ParameterInventoryEntry } from './parameter-analysis.js';
import type { SafeTransactionSuiteResult } from './transaction-tests.js';

export interface BlackboxReportFinding extends HeaderFinding {
  readonly url: string;
  readonly status: 'observed';
}

export interface BlackboxReport {
  readonly schemaVersion: '1.0';
  readonly target: string;
  readonly generatedAt: string;
  readonly summary: {
    readonly pagesVisited: number;
    readonly requestFailures: number;
    readonly observations: number;
    readonly endpointReferences: number;
    readonly parameterNames: number;
    readonly aiHypotheses: number;
    readonly sitemapDiscovered: number;
    readonly robotsHints: number;
  };
  readonly findings: readonly BlackboxReportFinding[];
  readonly pages: CrawlResult['pages'];
  readonly failures: readonly { readonly url: string; readonly code: string }[];
  readonly parameterInventory: readonly ParameterInventoryEntry[];
  readonly localStorageInventory?: { readonly origin: string; readonly keyCount: number; readonly keys: readonly string[] };
  readonly sitemapUrls: readonly string[];
  readonly robotsDisallowedPaths: readonly string[];
  readonly aiTriage?: AiTriageResult;
  readonly aiTriageError?: string;
  readonly transactionTests?: SafeTransactionSuiteResult;
}

export interface SarifLog {
  readonly $schema: string;
  readonly version: '2.1.0';
  readonly runs: readonly [{
    readonly tool: {
      readonly driver: {
        readonly name: 'Shannon Blackbox';
        readonly informationUri: 'https://github.com/Abdelrahman-AlShraideh/shannon';
        readonly rules: readonly {
          readonly id: string;
          readonly shortDescription: { readonly text: string };
          readonly fullDescription: { readonly text: string };
          readonly help: { readonly text: string };
          readonly defaultConfiguration: {
            readonly level: 'note' | 'warning' | 'error';
          };
        }[];
      };
    };
    readonly results: readonly {
      readonly ruleId: string;
      readonly level: 'note' | 'warning' | 'error';
      readonly message: { readonly text: string };
      readonly locations: readonly [{
        readonly physicalLocation: {
          readonly artifactLocation: { readonly uri: string };
        };
      }];
      readonly properties: {
        readonly status: 'observed';
        readonly evidence: string;
      };
    }[];
  }];
}

const SENSITIVE_PATH_MARKERS = new Set([
  'reset', 'reset-password', 'password-reset', 'invite', 'invitation',
  'magic-link', 'verify', 'verification', 'token', 'access-token',
  'refresh-token', 'session-token',
]);

function sanitizeContentType(rawContentType: string): string {
  const mediaType = rawContentType.split(';', 1)[0]?.trim().toLowerCase() ?? '';
  return /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/u.test(mediaType)
    ? mediaType
    : '[REDACTED]';
}

export function redactUrl(rawUrl: string): string {
  try {
    const url = new URL(rawUrl);
    url.username = '';
    url.password = '';
    url.hash = '';
    const queryEntries = [...url.searchParams.entries()];
    if (queryEntries.length > 0) {
      url.search = '';
      for (const [key] of queryEntries) {
        url.searchParams.append(
          sanitizeParameterName(key),
          '[REDACTED]',
        );
      }
    }
    const segments = url.pathname.split('/');
    for (let index = 1; index < segments.length; index++) {
      const previous = decodeURIComponent(segments[index - 1] ?? '').toLowerCase();
      const current = decodeURIComponent(segments[index] ?? '');
      if (
        SENSITIVE_PATH_MARKERS.has(previous) ||
        looksSecretShaped(current)
      ) {
        segments[index] = '[REDACTED]';
      }
    }
    url.pathname = segments.join('/');
    return url.toString();
  } catch {
    return '[REDACTED_URL]';
  }
}

function redactPath(rawPath: string, baseUrl: string): string {
  try {
    const resolved = new URL(rawPath, baseUrl);
    const sanitized = new URL(redactUrl(resolved.toString()));
    return `${sanitized.pathname}${sanitized.search}`;
  } catch {
    return '[REDACTED_PATH]';
  }
}

function sarifLevel(severity: HeaderFindingSeverity): 'note' | 'warning' | 'error' {
  if (severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  if (severity === 'low') return 'note';
  return 'note';
}

function markdownInline(value: string): string {
  return value
    .replace(/\r?\n/gu, ' ')
    .replaceAll('`', '')
    .replaceAll('*', '')
    .replaceAll('_', '')
    .replaceAll('~', '')
    .replaceAll('|', '')
    .replaceAll('#', '')
    .replaceAll('<', '')
    .replaceAll('>', '')
    .replaceAll('[', '')
    .replaceAll(']', '')
    .replaceAll('(', '')
    .replaceAll(')', '')
    .slice(0, 2048);
}
function markdownCell(value: string): string {
  return value
    .replace(/[\r\n]+/gu, ' ')
    .replace(/\\/gu, '\\\\')
    .replace(/\|/gu, '\\|')
    .replace(/[<>]/gu, '')
    .replace(/([*_~\x60\[\]()#+!])/gu, '\\$1')
    .slice(0, 2048);
}

export function createBlackboxReport(
  crawl: CrawlResult,
  generatedAt = new Date().toISOString(),
  aiTriage?: AiTriageResult,
  aiTriageError?: string,
  localStorageInventory?: { readonly origin: string; readonly keyCount: number; readonly keys: readonly string[] },
  transactionTests?: SafeTransactionSuiteResult,
): BlackboxReport {
  const pages = crawl.pages.map(page => {
    const safePage = { ...page };
    delete safePage.title;
    return {
      ...safePage,
      contentType: sanitizeContentType(page.contentType),
      url: redactUrl(page.url),
      links: page.links.map(redactUrl),
      references: page.references.map(reference => ({
        ...reference,
        url: redactUrl(reference.url),
        ...(reference.parameters !== undefined && {
          parameters: reference.parameters.map(sanitizeParameterName),
        }),
      })),
    };
  });
  const failures = crawl.failures.map(failure => ({
    url: redactUrl(failure.url),
    code: failure.code,
  }));
  const sanitizedAiTriage = aiTriage === undefined
    ? undefined
    : {
        ...aiTriage,
        hypotheses: aiTriage.hypotheses.map(hypothesis => ({
          ...hypothesis,
          evidenceUrls: hypothesis.evidenceUrls.map(redactUrl),
        })),
      };

  const sanitizedTransactionTests = transactionTests === undefined
    ? undefined
    : {
        ...transactionTests,
        authorizationDiscoveries: transactionTests.authorizationDiscoveries.map(discovery => ({
          ...discovery,
          collectionUrl: redactUrl(discovery.collectionUrl),
        })),
        authorizationChecks: transactionTests.authorizationChecks.map(check => ({
          ...check,
          url: redactUrl(check.url),
        })),
        scenarios: transactionTests.scenarios.map(scenario => ({
          ...scenario,
          steps: scenario.steps.map(step => ({
            ...step,
            url: redactUrl(step.url),
          })),
        })),
      };

  const findings: BlackboxReportFinding[] = pages.flatMap(page =>
    page.headerFindings.map(finding => ({
      ...finding,
      url: page.url,
      status: 'observed' as const,
    })),
  );

  return {
    schemaVersion: '1.0',
    target: redactUrl(crawl.startUrl),
    generatedAt,
    summary: {
      pagesVisited: crawl.pages.length,
      requestFailures: failures.length,
      observations: findings.length,
      endpointReferences: new Set(crawl.pages.flatMap(page =>
        page.references.map(reference => `${reference.kind}:${reference.method ?? ''}:${reference.url}`),
      )).size,
      parameterNames: new Set(crawl.pages.flatMap(page =>
        page.references.flatMap(reference => reference.parameters ?? []),
      )).size,
      aiHypotheses: sanitizedAiTriage?.hypotheses.length ?? 0,
      sitemapDiscovered: crawl.sitemapUrls.length,
      robotsHints: crawl.robotsDisallowedPaths.length,
    },
    findings,
    pages,
    failures,
    parameterInventory: analyzeParameterInventory(crawl),
    ...(localStorageInventory !== undefined && {
      localStorageInventory: {
        origin: redactUrl(localStorageInventory.origin),
        keyCount: localStorageInventory.keys.map(sanitizeParameterName).filter(key => key.length > 0).length,
        keys: localStorageInventory.keys.map(sanitizeParameterName).filter(key => key.length > 0),
      },
    }),
    sitemapUrls: crawl.sitemapUrls.map(redactUrl),
    robotsDisallowedPaths: crawl.robotsDisallowedPaths.map(path => redactPath(path, crawl.startUrl)),
    ...(sanitizedAiTriage !== undefined && { aiTriage: sanitizedAiTriage }),
    ...(aiTriageError !== undefined && { aiTriageError }),
    ...(sanitizedTransactionTests !== undefined && { transactionTests: sanitizedTransactionTests }),
  };
}

export function renderMarkdownReport(report: BlackboxReport): string {
  const lines = [
    '# Blackbox Security Assessment',
    '',
    `- Target: ${report.target}`,
    `- Generated: ${report.generatedAt}`,
    `- Pages visited: ${report.summary.pagesVisited}`,
    `- Request failures: ${report.summary.requestFailures}`,
    `- Observations: ${report.summary.observations}`,
    `- Endpoint references: ${report.summary.endpointReferences}`,
    `- Parameter names discovered: ${report.summary.parameterNames}`,
    `- AI hypotheses (unverified): ${report.summary.aiHypotheses}`,
    `- Sitemap URLs discovered: ${report.summary.sitemapDiscovered}`,
    `- Robots disallow hints: ${report.summary.robotsHints}`,
    '',
    '> These results are automated security-header observations. They are not proof of exploitability and require manual review.',
    '',
    '## Observations',
    '',
  ];

  if (report.findings.length === 0) {
    lines.push('No security-header observations were recorded.', '');
  } else {
    for (const finding of report.findings) {
      lines.push(
        `### ${markdownInline(finding.title)}`,
        '',
        `- Severity: ${finding.severity}`,
        `- Status: ${finding.status}`,
        `- URL: ${markdownCell(finding.url)}`,
        `- Evidence: ${markdownInline(finding.evidence)}`,
        `- Recommendation: ${markdownInline(finding.recommendation)}`,
        '',
      );
    }
  }

  if (report.transactionTests !== undefined) {
    const tests = report.transactionTests;
    lines.push(
      '## Read-Only Transaction and Authorization Checks',
      '',
      `- Overall status: ${tests.status}`,
      `- Read-only scenarios: ${tests.scenarios.length}`,
      `- Differential authorization checks: ${tests.authorizationChecks.length}`,
      `- Automatic record discovery checks: ${tests.authorizationDiscoveries.length}`,
      '',
      '> A passed authorization comparison means only that the selected status codes matched the configured expectations. A needs-review result is not proof of unauthorized data access; no response bodies are retained.',
      '',
    );
    for (const check of tests.authorizationChecks) {
      lines.push(
        `### Authorization check: ${markdownInline(check.id)}`,
        '',
        `- Status: ${check.status}`,
        `- URL: ${markdownCell(check.url)}`,
        `- Owner identity status: ${check.ownerStatusCode ?? check.ownerErrorCode ?? 'not run'}`,
        `- Second test identity status: ${check.otherStatusCode ?? check.otherErrorCode ?? 'not run'}`,
        '',
      );
    }
    for (const discovery of tests.authorizationDiscoveries) {
      lines.push(
        `### Automatic record check: ${markdownInline(discovery.id)}`,
        '',
        `- Status: ${discovery.status}`,
        `- Owner collection: ${markdownCell(discovery.collectionUrl)}`,
        `- Records found in test account: ${discovery.recordsDiscovered}`,
        `- Records checked under both identities: ${discovery.recordsTested}`,
        `- Records accessible to second identity: ${discovery.otherIdentityAccessible}`,
        ...(discovery.errorCode !== undefined ? [`- Review code: ${markdownInline(discovery.errorCode)}`] : []),
        '',
      );
    }
    for (const scenario of tests.scenarios) {
      lines.push(`### Scenario: ${markdownInline(scenario.id)} — ${scenario.status}`, '');
      for (const step of scenario.steps) {
        lines.push(
          `- ${markdownInline(step.id)}: ${step.method} ${markdownCell(step.url)} — ${step.statusCode ?? step.errorCode ?? 'not run'}`,
        );
      }
      lines.push('');
    }
  }

  if (report.localStorageInventory !== undefined) {
    lines.push(
      '## Same-Origin Browser Storage Inventory',
      '',
      `- Origin: ${markdownCell(report.localStorageInventory.origin)}`,
      `- Non-secret key names: ${report.localStorageInventory.keyCount}`,
      `- Keys: ${report.localStorageInventory.keys.map(markdownCell).join(', ') || 'None'}`,
      '',
      '> Storage values are intentionally excluded from this report and are never replayed by the HTTP crawler.',
      '',
    );
  }

  lines.push('## AI Triage Hypotheses', '');
  if (report.aiTriageError !== undefined) {
    lines.push(`AI triage failed: ${markdownInline(report.aiTriageError)}`, '');
  } else if (!report.aiTriage || report.aiTriage.hypotheses.length === 0) {
    lines.push('No AI hypotheses were generated.', '');
  } else {
    lines.push(
      `Model: ${report.aiTriage.model}`,
      '',
      '> AI-generated hypotheses are unverified leads, not confirmed vulnerabilities. Validate manually before reporting.',
      '',
    );
    for (const hypothesis of report.aiTriage.hypotheses) {
      lines.push(
        `### ${markdownInline(hypothesis.title)}`,
        '',
        `- Status: ${hypothesis.status}`,
        `- Category: ${hypothesis.category}`,
        `- Severity estimate: ${hypothesis.severity}`,
        `- Confidence estimate: ${hypothesis.confidence}`,
        `- Rationale: ${markdownInline(hypothesis.rationale)}`,
        `- Evidence URLs: ${hypothesis.evidenceUrls.map(markdownCell).join(', ')}`,
        `- Safe verification: ${markdownInline(hypothesis.safeVerification)}`,
        '',
      );
    }
  }

  lines.push('## Crawled Pages', '');
  lines.push('| URL | Status | Depth | Content type |');
  lines.push('| --- | ---: | ---: | --- |');
  for (const page of report.pages) {
    lines.push(
      `| ${markdownCell(page.url)} | ${page.statusCode} | ${page.depth} | ${markdownCell(page.contentType)} |`,
    );
  }

  lines.push('', '## Endpoint Reference Inventory', '');
  lines.push('| Type | Method | Parameters | URL |');
  lines.push('| --- | --- | --- | --- |');
  const references = report.pages.flatMap(page => page.references);
  if (references.length === 0) {
    lines.push('| — | — | — | No references discovered |');
  } else {
    for (const reference of references) {
      lines.push(
        `| ${markdownCell(reference.kind)} | ${markdownCell(reference.method ?? '—')} | ${(reference.parameters ?? []).map(markdownCell).join(', ')} | ${markdownCell(reference.url)} |`,
      );
    }
  }

  lines.push('', '## Passive Parameter Inventory', '');
  lines.push('Parameter names are heuristically categorized for analyst review. This is inventory only, not evidence of a vulnerability; no parameter values are stored.', '');
  if (report.parameterInventory.length === 0) {
    lines.push('No parameter names were discovered.', '');
  } else {
    lines.push('| Parameter | Category | Occurrences | References |');
    lines.push('| --- | --- | ---: | ---: |');
    for (const parameter of report.parameterInventory) {
      lines.push(`| ${markdownCell(parameter.name)} | ${parameter.category} | ${parameter.occurrences} | ${parameter.referenceCount} |`);
    }
    lines.push('');
  }

  lines.push('', '## Robots.txt Disallow Hints', '');
  if (report.robotsDisallowedPaths.length === 0) {
    lines.push('No disallow paths were observed or robots discovery was not enabled.', '');
  } else {
    for (const route of report.robotsDisallowedPaths) lines.push(`- ${markdownCell(route)}`);
    lines.push('');
  }

  lines.push('', '## Sitemap Discovery', '');
  if (report.sitemapUrls.length === 0) {
    lines.push('Not requested or no in-scope URLs found.', '');
  } else {
    for (const url of report.sitemapUrls) lines.push(`- ${markdownCell(url)}`);
    lines.push('');
  }

  lines.push('', '## Advertised HTTP Methods', '');
  const methodPages = report.pages.filter(page => page.allowedMethods !== undefined);
  if (methodPages.length === 0) {
    lines.push('Not probed. Re-run with the opt-in OPTIONS probe to collect the Allow header.', '');
  } else {
    lines.push('| URL | Allow |');
    lines.push('| --- | --- |');
    for (const page of methodPages) {
      lines.push(
        `| ${markdownCell(page.url)} | ${(page.allowedMethods ?? []).join(', ') || 'No Allow header'} |`,
      );
    }
    lines.push('');
  }

  lines.push('', '## Request Failures', '');
  if (report.failures.length === 0) {
    lines.push('None.', '');
  } else {
    for (const failure of report.failures) {
      lines.push(
        `- ${markdownInline(failure.code)}: ${markdownCell(failure.url)} — Details omitted for safety.`,
      );
    }
    lines.push('');
  }

  return lines.join('\n');
}

export function renderSarifReport(report: BlackboxReport): SarifLog {
  const rulesById = new Map<string, BlackboxReportFinding>();
  for (const finding of report.findings) {
    if (!rulesById.has(finding.id)) rulesById.set(finding.id, finding);
  }

  const rules = [...rulesById.values()].map(finding => ({
    id: finding.id,
    shortDescription: { text: finding.title },
    fullDescription: { text: finding.evidence },
    help: { text: finding.recommendation },
    defaultConfiguration: { level: sarifLevel(finding.severity) },
  }));

  const results = report.findings.map(finding => ({
    ruleId: finding.id,
    level: sarifLevel(finding.severity),
    message: { text: finding.title },
    locations: [{
      physicalLocation: {
        artifactLocation: { uri: finding.url },
      },
    }] as const,
    properties: {
      status: finding.status,
      evidence: finding.evidence,
    },
  }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'Shannon Blackbox',
          informationUri: 'https://github.com/Abdelrahman-AlShraideh/shannon',
          rules,
        },
      },
      results,
    }],
  };
}
