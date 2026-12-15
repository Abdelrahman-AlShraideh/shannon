import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createOpenAiCompatibleSecurityAgent, runBlackboxSecurityAgent, type BlackboxSecurityAgent } from './security-agent.js';
import type { CrawlResult, SafeRequest } from './crawler.js';
import type { BlackboxScope } from './scope.js';

const scope: BlackboxScope = {
  allowedHosts: ['example.com'],
  allowedPorts: [443],
  allowedPaths: ['/search'],
};

function sampleCrawl(): CrawlResult {
  return {
    startUrl: 'https://example.com/search',
    pages: [{
      url: 'https://example.com/search?q=private-original-value',
      statusCode: 200,
      depth: 0,
      contentType: 'text/html',
      links: [],
      references: [{
        url: 'https://example.com/search?q=private-original-value',
        kind: 'api-reference',
        parameters: ['q'],
      }],
      headerFindings: [],
    }],
    failures: [],
    discoveredUrls: ['https://example.com/search?q=private-original-value'],
    sitemapUrls: [],
    robotsDisallowedPaths: [],
  };
}

describe('AI-planned safe Blackbox agent', () => {
  it('validates its plan and executes only selected scoped OPTIONS and inert GET checks', async () => {
    const agent: BlackboxSecurityAgent = {
      planChecks: async () => [
        { targetId: 'target-1', kind: 'options' },
        { targetId: 'target-1', kind: 'reflected-markup' },
        { targetId: 'target-1', kind: 'cors' },
        { targetId: 'unknown-target', kind: 'options' },
      ],
    };
    const methods: string[] = [];
    const request: SafeRequest = async (url, _scope, options) => {
      const method = options?.method ?? 'GET';
      methods.push(method);
      if (method === 'OPTIONS') {
        return {
          url,
          statusCode: 204,
          headers: {
            allow: 'GET, OPTIONS, TRACE',
            ...(options?.headers?.origin === 'https://shannon-probe.invalid' && {
              'access-control-allow-origin': 'https://shannon-probe.invalid',
              'access-control-allow-credentials': 'true',
            }),
          },
          body: Buffer.alloc(0),
          redirects: 0,
        };
      }
      const marker = new URL(url).searchParams.get('q') ?? '';
      return {
        url,
        statusCode: 200,
        headers: { 'content-type': 'text/html' },
        body: Buffer.from(`<html>${marker}</html>`),
        redirects: 0,
      };
    };

    const result = await runBlackboxSecurityAgent(sampleCrawl(), scope, agent, {
      minRequestIntervalMs: 1000,
    }, request);
    assert.deepEqual(methods, ['GET', 'OPTIONS', 'OPTIONS']);
    assert.ok(result.pages[0]?.headerFindings.some(finding => finding.id === 'reflected-inert-markup'));
    assert.ok(result.pages[0]?.headerFindings.some(finding => finding.id === 'potentially-sensitive-http-methods-advertised'));
    assert.ok(result.pages[0]?.headerFindings.some(finding => finding.id === 'cors-reflects-untrusted-origin'));
    assert.deepEqual(result.pages[0]?.allowedMethods, ['GET', 'OPTIONS', 'TRACE']);
  });

  it('sends redacted URL metadata, not original query values, to the AI planner', async () => {
    let plannerInput = '';
    const agent = createOpenAiCompatibleSecurityAgent({
      apiKey: 'test-key',
      model: 'test-model',
    }, async (_input, init) => {
      const body = JSON.parse(String(init?.body)) as { messages: Array<{ content: string }> };
      plannerInput = body.messages[1]?.content ?? '';
      return new Response(JSON.stringify({
        choices: [{ message: { content: JSON.stringify({ checks: [{ targetId: 'target-1', kind: 'options' }] }) } }],
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    });
    const request: SafeRequest = async url => ({
      url,
      statusCode: 204,
      headers: { allow: 'GET, OPTIONS' },
      body: Buffer.alloc(0),
      redirects: 0,
    });
    await runBlackboxSecurityAgent(sampleCrawl(), scope, agent, {}, request);
    assert.doesNotMatch(plannerInput, /private-original-value/u);
    assert.match(plannerInput, /REDACTED/u);
  });

  it('discards unrecognized targets and never issues a request for an invalid plan', async () => {
    const agent: BlackboxSecurityAgent = {
      planChecks: async () => [{ targetId: 'invented', kind: 'options' }],
    };
    let called = false;
    const request: SafeRequest = async url => {
      called = true;
      return { url, statusCode: 200, headers: {}, body: Buffer.alloc(0), redirects: 0 };
    };
    const result = await runBlackboxSecurityAgent(sampleCrawl(), scope, agent, {}, request);
    assert.equal(called, false);
    assert.equal(result.pages[0]?.allowedMethods, undefined);
  });
});
