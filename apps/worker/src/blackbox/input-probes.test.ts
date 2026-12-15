import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { probeInputErrorDifferential, probeReflectedMarkup } from './input-probes.js';
import type { CrawlResult, SafeRequest } from './crawler.js';
import type { BlackboxScope } from './scope.js';

const scope: BlackboxScope = {
  allowedHosts: ['example.com'],
  allowedPorts: [443],
  allowedPaths: ['/search'],
};

function crawl(url: string): CrawlResult {
  return {
    startUrl: 'https://example.com/search',
    pages: [{
      url,
      statusCode: 200,
      depth: 0,
      contentType: 'text/html',
      links: [],
      references: [],
      headerFindings: [],
    }],
    failures: [],
    discoveredUrls: [url],
    sitemapUrls: [],
    robotsDisallowedPaths: [],
  };
}

describe('bounded reflected-markup probes', () => {
  it('reports an unescaped inert marker as an informational manual-review lead', async () => {
    let requestedUrl = '';
    let requestedMethod = '';
    const request: SafeRequest = async (url, _scope, options) => {
      requestedUrl = url;
      requestedMethod = options?.method ?? '';
      const marker = new URL(url).searchParams.get('q') ?? '';
      return {
        url,
        statusCode: 200,
        headers: { 'content-type': 'text/html; charset=utf-8' },
        body: Buffer.from(`<html><body>${marker}</body></html>`),
        redirects: 0,
      };
    };

    const result = await probeReflectedMarkup(crawl('https://example.com/search?q=old'), scope, {}, request);
    const finding = result.pages[0]?.headerFindings[0];
    assert.equal(requestedMethod, 'GET');
    assert.equal(new URL(requestedUrl).searchParams.get('q')?.startsWith('<shannon-probe-'), true);
    assert.equal(finding?.id, 'reflected-inert-markup');
    assert.equal(finding?.severity, 'info');
    assert.match(finding?.evidence ?? '', /Script execution was not attempted/u);
  });

  it('skips sensitive parameter names and never probes a path outside explicit scope', async () => {
    let calls = 0;
    const request: SafeRequest = async url => {
      calls++;
      return {
        url,
        statusCode: 200,
        headers: { 'content-type': 'text/html' },
        body: Buffer.from('no reflection'),
        redirects: 0,
      };
    };
    const input = crawl('https://example.com/search?token=private&email=user%40example.com');
    await probeReflectedMarkup(input, scope, {}, request);
    assert.equal(calls, 0);

    const outOfScope = crawl('https://example.com/admin?query=private');
    await probeReflectedMarkup(outOfScope, scope, {}, request);
    assert.equal(calls, 0);
  });

  it('does not create a finding for escaped markup', async () => {
    const request: SafeRequest = async (url) => {
      const marker = new URL(url).searchParams.get('q') ?? '';
      return {
        url,
        statusCode: 200,
        headers: { 'content-type': 'text/html' },
        body: Buffer.from(marker.replaceAll('<', '&lt;').replaceAll('>', '&gt;')),
        redirects: 0,
      };
    };
    const result = await probeReflectedMarkup(crawl('https://example.com/search?q=old'), scope, {}, request);
    assert.equal(result.pages[0]?.headerFindings.length, 0);
  });
  it('reports only a differential database error after a fixed quote variation', async () => {
    const requests: string[] = [];
    const privateDiagnostic = 'SQLSTATE[42S02]: Base table or view not found: private_table_name';
    const request: SafeRequest = async (url, _scope, options) => {
      requests.push(url);
      assert.equal(options?.method, 'GET');
      assert.equal(options?.followRedirects, false);
      return {
        url,
        statusCode: 200,
        headers: { 'content-type': 'application/json' },
        body: Buffer.from(requests.length === 1 ? '{"ok":true}' : JSON.stringify({ error: privateDiagnostic })),
        redirects: 0,
      };
    };

    const result = await probeInputErrorDifferential(
      crawl('https://example.com/search?q=private-original-value'),
      scope,
      { minRequestIntervalMs: 0 },
      request,
    );
    const serialized = JSON.stringify(result);

    assert.equal(requests.length, 2);
    assert.equal(new URL(requests[0]!).searchParams.get('q'), 'shannon-probe');
    assert.equal(new URL(requests[1]!).searchParams.get('q'), "'");
    assert.equal(result.pages[0]?.headerFindings[0]?.id, 'possible-input-triggered-database-error');
    assert.ok(!serialized.includes(privateDiagnostic));
    assert.ok(!serialized.includes('private_table_name'));
    assert.ok(!serialized.includes('private-original-value'));
  });

  it('does not report database errors already present in the normalized baseline', async () => {
    const diagnostic = 'SQLSTATE[42S02] database error';
    const request: SafeRequest = async url => ({
      url,
      statusCode: 500,
      headers: { 'content-type': 'text/plain' },
      body: Buffer.from(diagnostic),
      redirects: 0,
    });

    const result = await probeInputErrorDifferential(
      crawl('https://example.com/search?q=old'),
      scope,
      {},
      request,
    );

    assert.equal(result.pages[0]?.headerFindings.length, 0);
  });

});
