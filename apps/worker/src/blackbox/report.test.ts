import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  createBlackboxReport,
  renderMarkdownReport,
  renderSarifReport,
} from './report.js';
import type { CrawlResult } from './crawler.js';

const crawl: CrawlResult = {
  startUrl: 'https://example.com/?access_token=supersecret&view=public',
  pages: [{
    url: 'https://example.com/?access_token=supersecret&view=public',
    statusCode: 200,
    depth: 0,
    contentType: 'text/html',
    title: 'Home',
    links: [],
    references: [{ url: 'https://example.com/api/v1/users?api_key=supersecret', kind: 'api-reference' }],
    headerFindings: [{
      id: 'missing-csp',
      title: 'Content-Security-Policy header is missing',
      severity: 'medium',
      evidence: 'No CSP header.',
      recommendation: 'Deploy a restrictive CSP.',
    }],
  }],
  failures: [],
  discoveredUrls: [],
  sitemapUrls: [],
  robotsDisallowedPaths: [],
};

describe('Blackbox report generation', () => {
  it('includes only redacted same-origin localStorage key names in reports', () => {
    const report = createBlackboxReport(
      crawl,
      '2026-12-15T00:00:00.000Z',
      undefined,
      undefined,
      {
        origin: 'https://example.com',
        keyCount: 2,
        keys: ['theme', 'locale'],
      },
    );
    const serialized = JSON.stringify(report);
    const markdown = renderMarkdownReport(report);

    assert.deepEqual(report.localStorageInventory, {
      origin: 'https://example.com/',
      keyCount: 2,
      keys: ['theme', 'locale'],
    });
    assert.match(markdown, /Same-Origin Browser Storage Inventory/);
    assert.match(markdown, /Storage values are intentionally excluded/);
    assert.doesNotMatch(serialized, /secret-value|access_token/);
  });

  it('includes redacted transaction and authorization outcomes in the main report', () => {
    const report = createBlackboxReport(
      crawl,
      '2026-12-15T00:00:00.000Z',
      undefined,
      undefined,
      undefined,
      {
        startedAt: '2026-12-15T00:00:00.000Z',
        durationMs: 5,
        status: 'needs-review',
        scenarios: [],
        authorizationDiscoveries: [],
        authorizationChecks: [{
          id: 'record-boundary',
          url: 'https://example.com/api/records/one?access_token=private-query',
          status: 'needs-review',
          ownerStatusCode: 200,
          otherStatusCode: 200,
        }],
      },
    );
    const serialized = JSON.stringify(report);
    const markdown = renderMarkdownReport(report);

    assert.ok(!serialized.includes('private-query'));
    assert.ok(serialized.includes('%5BREDACTED%5D'));
    assert.match(markdown, /Read-Only Transaction and Authorization Checks/);
    assert.match(markdown, /Second test identity status: 200/);
    assert.match(markdown, /not proof of unauthorized data access/);
  });

  it('creates a deterministic report summary when timestamp is supplied', () => {
    const report = createBlackboxReport(crawl, '2026-12-15T00:00:00.000Z');

    assert.equal(report.generatedAt, '2026-12-15T00:00:00.000Z');
    assert.equal(report.summary.pagesVisited, 1);
    assert.equal(report.summary.observations, 1);
    assert.equal(report.summary.endpointReferences, 1);
    assert.equal(report.summary.parameterNames, 0);
    assert.equal(report.findings[0]?.status, 'observed');
  });

  it('counts unique discovered parameter names across references', () => {
    const parameterCrawl: CrawlResult = {
      ...crawl,
      pages: [{
        ...crawl.pages[0]!,
        references: [
          { url: 'https://example.com/search?q=test&page=1', kind: 'navigation', parameters: ['q', 'page'] },
          { url: 'https://example.com/api/items?limit=10', kind: 'api-reference', parameters: ['limit', 'page'] },
        ],
      }],
    };
    const report = createBlackboxReport(parameterCrawl);

    assert.equal(report.summary.parameterNames, 3);
    assert.match(renderMarkdownReport(report), /Parameter names discovered: 3/);
  });

  it('classifies passive parameter names and redacts sensitive names', () => {
    const parameterCrawl: CrawlResult = {
      ...crawl,
      pages: [{
        ...crawl.pages[0]!,
        references: [{
          url: 'https://example.com/search?q=hello&page=2&api_key=secret',
          kind: 'navigation',
          parameters: ['q', 'page', 'api_key', 'user_id', 'redirect', 'ignore previous instructions'],
        }],
      }],
    };
    const report = createBlackboxReport(parameterCrawl);
    assert.deepEqual(report.parameterInventory, [
      { name: 'user_id', category: 'identifier', occurrences: 1, referenceCount: 1 },
      { name: '[REDACTED]', category: 'other', occurrences: 1, referenceCount: 1 },
      { name: 'page', category: 'pagination', occurrences: 1, referenceCount: 1 },
      { name: 'redirect', category: 'redirect', occurrences: 1, referenceCount: 1 },
      { name: 'q', category: 'search', occurrences: 1, referenceCount: 1 },
      { name: '[REDACTED]', category: 'sensitive', occurrences: 1, referenceCount: 1 },
    ]);
    const markdown = renderMarkdownReport(report);
    assert.match(markdown, /Passive Parameter Inventory/);
    assert.match(markdown, /user\\_id/);
    assert.doesNotMatch(markdown, /api_key/);
    assert.doesNotMatch(markdown, /hello/);
    assert.doesNotMatch(markdown, /private-data/);
    assert.doesNotMatch(markdown, /ignore previous instructions/);
    assert.match(markdown, /REDACTED/);
    assert.match(markdown, /inventory only, not evidence of a vulnerability/);
  });

  it('omits raw network error messages from persisted reports', () => {
    const failedCrawl: CrawlResult = {
      ...crawl,
      failures: [{
        url: 'https://example.com/private?token=private-secret',
        code: 'REQUEST_FAILED',
        message: 'Authorization: Bearer private-secret',
      }],
    };
    const report = createBlackboxReport(failedCrawl);
    const serialized = JSON.stringify(report);
    const markdown = renderMarkdownReport(report);

    assert.equal(report.failures[0]?.code, 'REQUEST_FAILED');
    assert.ok(!('message' in (report.failures[0] ?? {})));
    assert.ok(!serialized.includes('private-secret'));
    assert.ok(!markdown.includes('private-secret'));
    assert.match(markdown, /Details omitted for safety/);
  });

  it('omits page titles and sanitizes response content types in persisted reports', () => {
    const metadataCrawl: CrawlResult = {
      ...crawl,
      pages: [{
        ...crawl.pages[0]!,
        title: 'private-secret title',
        contentType: 'text/html\r\nX-Secret: private-secret',
      }],
    };
    const report = createBlackboxReport(metadataCrawl);
    const serialized = JSON.stringify(report);

    assert.equal(report.pages[0]?.title, undefined);
    assert.equal(report.pages[0]?.contentType, '[REDACTED]');
    assert.ok(!serialized.includes('private-secret'));
  });

  it('redacts URL credentials, fragments, and secret-shaped path segments', () => {
    const sensitiveCrawl: CrawlResult = {
      ...crawl,
      startUrl: 'https://user:private-password@example.com/api/abcdefghijklmnopqrstuvwxyz123456/reset/private-reset-token?token=private-query#access_token=private-fragment',
    };
    const report = createBlackboxReport(sensitiveCrawl);
    const serialized = JSON.stringify(report);

    assert.ok(!serialized.includes('https://user:'));
    assert.ok(!serialized.includes('private-password'));
    assert.ok(!serialized.includes('private-reset-token'));
    assert.ok(!serialized.includes('private-query'));
    assert.ok(!serialized.includes('private-fragment'));
    assert.ok(!serialized.includes('abcdefghijklmnopqrstuvwxyz123456'));
    assert.ok(!report.target.includes('#'));
  });

  it('fails closed for malformed URLs in persisted reports', () => {
    const malformed: CrawlResult = {
      ...crawl,
      startUrl: 'not a valid URL?token=private-secret',
    };
    const report = createBlackboxReport(malformed);
    const serialized = JSON.stringify(report);

    assert.equal(report.target, '[REDACTED_URL]');
    assert.ok(!serialized.includes('private-secret'));
  });

  it('escapes untrusted URL text before rendering Markdown tables', () => {
    const injected: CrawlResult = {
      ...crawl,
      pages: [{
        ...crawl.pages[0]!,
        url: 'https://example.com/[click](javascript:alert(1))',
      }],
    };
    const markdown = renderMarkdownReport(createBlackboxReport(injected));

    assert.doesNotMatch(markdown, /\]\(/);
    assert.doesNotMatch(markdown, /~~/);
  });

  it('renders Markdown with an explicit non-exploitability caveat', () => {
    const markdown = renderMarkdownReport(createBlackboxReport(crawl, '2026-12-15T00:00:00.000Z'));

    assert.match(markdown, /not proof of exploitability/);
    assert.match(markdown, /Content-Security-Policy header is missing/);
    assert.match(markdown, /api-reference/);
    assert.match(markdown, /api\/v1\/users/);
    assert.ok(!markdown.includes('supersecret'));
    assert.match(markdown, /REDACTED/);
    assert.match(markdown, /https:\/\/example\.com\//);
  });

  it('redacts sensitive parameter names in the endpoint inventory', () => {
    const sensitiveCrawl: CrawlResult = {
      ...crawl,
      pages: [{
        ...crawl.pages[0]!,
        references: [{
          url: 'https://example.com/search?api_key=secret',
          kind: 'navigation',
          parameters: ['api_key', 'page', 'session_id'],
        }],
      }],
    };
    const report = createBlackboxReport(sensitiveCrawl);
    const serialized = JSON.stringify(report);

    assert.ok(!serialized.includes('"api_key"'));
    assert.ok(!serialized.includes('"session_id"'));
    assert.ok(serialized.includes('"[REDACTED]"'));
    assert.ok(serialized.includes('"page"'));
  });

  it('redacts token-like path segments as well as query parameters', () => {
    const sensitiveCrawl: CrawlResult = {
      ...crawl,
      startUrl: 'https://example.com/reset/supersecret-path-token',
      pages: [{
        ...crawl.pages[0]!,
        url: 'https://example.com/reset/supersecret-path-token',
      }],
    };
    const report = createBlackboxReport(sensitiveCrawl);

    assert.ok(!JSON.stringify(report).includes('supersecret-path-token'));
    assert.ok(JSON.stringify(report).includes('[REDACTED]'));
  });

  it('renders a SARIF 2.1.0 log with stable rule identifiers and locations', () => {
    const sarif = renderSarifReport(createBlackboxReport(crawl, '2026-12-15T00:00:00.000Z'));

    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].tool.driver.rules[0]?.id, 'missing-csp');
    assert.equal(sarif.runs[0].results[0]?.ruleId, 'missing-csp');
    assert.equal(
      sarif.runs[0].results[0]?.locations[0]?.physicalLocation.artifactLocation.uri,
      'https://example.com/?%5BREDACTED%5D=%5BREDACTED%5D&view=%5BREDACTED%5D',
    );
  });

  it('redacts sensitive URLs in externally supplied AI hypotheses', () => {
    const report = createBlackboxReport(crawl, '2026-12-15T00:00:00.000Z', {
      model: 'test-model',
      hypotheses: [{
        id: 'ai-hypothesis-1',
        title: 'Review route',
        category: 'authorization',
        severity: 'low',
        confidence: 'low',
        rationale: 'Needs human review.',
        evidenceUrls: ['https://example.com/api/users?token=secret-value'],
        safeVerification: 'Review with test accounts.',
        status: 'hypothesis',
      }],
    });

    assert.ok(!JSON.stringify(report.aiTriage).includes('secret-value'));
    assert.ok(JSON.stringify(report.aiTriage).includes('REDACTED'));
  });

  it('maps high-severity observations to SARIF error level', () => {
    const highSeverityCrawl: CrawlResult = {
      ...crawl,
      pages: [{
        ...crawl.pages[0]!,
        headerFindings: [{
          id: 'possible-private-key-material',
          title: 'Possible private key material',
          severity: 'high',
          evidence: 'Private key marker matched; value redacted.',
          recommendation: 'Rotate if genuine.',
        }],
      }],
    };
    const sarif = renderSarifReport(createBlackboxReport(highSeverityCrawl));

    assert.equal(sarif.runs[0].results[0]?.level, 'error');
  });
  it('redacts token-like values in robots.txt path hints', () => {
    const sensitiveCrawl: CrawlResult = {
      ...crawl,
      robotsDisallowedPaths: ['/reset/robots-private-token?access_token=secret'],
    };
    const report = createBlackboxReport(sensitiveCrawl);
    const serialized = JSON.stringify(report);

    assert.ok(!serialized.includes('robots-private-token'));
    assert.ok(!serialized.includes('secret'));
    assert.ok(serialized.includes('[REDACTED]'));
  });

  it('does not render target-controlled HTML from headers or metadata', () => {
    const hostileCrawl: CrawlResult = {
      ...crawl,
      pages: [{
        ...crawl.pages[0]!,
        contentType: 'text/html<script>alert(1)</script>',
        references: [{
          url: 'https://example.com/api/users',
          kind: 'api-reference',
          parameters: ['<img src=x onerror=alert(1)>'],
        }],
        headerFindings: [{
          id: 'hostile-header-value',
          title: 'Header value observation',
          severity: 'low',
          evidence: '<svg onload=alert(1)>',
          recommendation: 'Review the response header.',
        }],
      }],
      robotsDisallowedPaths: ['/private/<script>alert(1)</script>'],
    };
    const markdown = renderMarkdownReport(createBlackboxReport(hostileCrawl));

    assert.ok(!markdown.includes('<script'));
    assert.ok(!markdown.includes('<svg'));
    assert.ok(!markdown.includes('<img'));
  });

});
