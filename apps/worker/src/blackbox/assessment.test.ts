import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { runBlackboxAssessment } from './assessment.js';
import type { SafeRequest } from './crawler.js';

describe('Blackbox assessment orchestration', () => {
  it('runs the bounded crawl and returns Markdown plus SARIF deliverables', async () => {
    const request: SafeRequest = async url => ({
      url,
      statusCode: 200,
      headers: {
        'content-type': 'text/html',
        'strict-transport-security': 'max-age=31536000',
        'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'strict-origin-when-cross-origin',
        'permissions-policy': 'camera=()',
      },
      body: Buffer.from('<title>Authorized Test</title>'),
      redirects: 0,
    });

    const result = await runBlackboxAssessment(
      'https://example.com/',
      {
        allowedHosts: ['example.com'],
        allowedPorts: [443],
      },
      { generatedAt: '2026-12-15T00:00:00.000Z' },
      request,
    );

    assert.equal(result.crawl.pages.length, 1);
    assert.equal(result.report.summary.pagesVisited, 1);
    assert.equal(result.report.generatedAt, '2026-12-15T00:00:00.000Z');
    assert.match(result.markdown, /Blackbox Security Assessment/);
    assert.equal(result.sarif.version, '2.1.0');
  });

  it('merges browser-discovered pages and references into the final report', async () => {
    const request: SafeRequest = async url => ({
      url,
      statusCode: 200,
      headers: { 'content-type': 'text/html' },
      body: Buffer.from('<html></html>'),
      redirects: 0,
    });
    const browserCrawl = {
      startUrl: 'https://example.com/',
      pages: [{
        url: 'https://example.com/app',
        statusCode: 200,
        depth: 1,
        contentType: 'text/html',
        links: ['https://example.com/app/settings'],
        references: [{ url: 'https://example.com/api/me', kind: 'api-reference' as const }],
        headerFindings: [],
      }],
      failures: [],
      discoveredUrls: ['https://example.com/app', 'https://example.com/api/me'],
      sitemapUrls: [],
      robotsDisallowedPaths: [],
    };

    const result = await runBlackboxAssessment(
      'https://example.com/',
      { allowedHosts: ['example.com'], allowedPorts: [443] },
      { browserCrawl },
      request,
    );

    assert.equal(result.report.summary.pagesVisited, 2);
    assert.ok(result.report.pages.some(page => page.url === 'https://example.com/app'));
    assert.ok(result.report.pages.some(page => page.references.some(reference => reference.url === 'https://example.com/api/me')));
  });

  it('includes optional AI hypotheses without promoting them to confirmed findings', async () => {
    const request: SafeRequest = async url => ({
      url,
      statusCode: 200,
      headers: { 'content-type': 'text/html' },
      body: Buffer.from('<title>Test</title>'),
      redirects: 0,
    });

    const result = await runBlackboxAssessment(
      'https://example.com/',
      { allowedHosts: ['example.com'], allowedPorts: [443] },
      {
        aiTriageProvider: {
          analyze: async () => ({
            model: 'test-model',
            hypotheses: [{
              id: 'ai-hypothesis-1',
              title: 'Review authorization policy',
              category: 'authorization',
              severity: 'low',
              confidence: 'low',
              rationale: 'An API route requires human review.',
              evidenceUrls: ['https://example.com/api/users'],
              safeVerification: 'Review access policy with test accounts.',
              status: 'hypothesis',
            }],
          }),
        },
      },
      request,
    );

    assert.equal(result.report.summary.aiHypotheses, 1);
    assert.equal(result.report.aiTriage?.hypotheses[0]?.status, 'hypothesis');
    assert.match(result.markdown, /unverified leads/);
  });

  it('preserves deterministic reports when optional AI triage fails', async () => {
    const request: SafeRequest = async url => ({
      url,
      statusCode: 200,
      headers: { 'content-type': 'text/html' },
      body: Buffer.from('<title>Test</title>'),
      redirects: 0,
    });

    const result = await runBlackboxAssessment(
      'https://example.com/',
      { allowedHosts: ['example.com'], allowedPorts: [443] },
      {
        aiTriageProvider: {
          analyze: async () => {
            throw new Error('provider unavailable: Authorization: Bearer private-secret');
          },
        },
      },
      request,
    );

    assert.equal(result.report.summary.pagesVisited, 1);
    assert.match(result.aiTriageError ?? '', /Provider details are omitted/);
    assert.ok(!JSON.stringify(result.report).includes('private-secret'));
    assert.match(result.markdown, /AI triage failed/);
  });
});
