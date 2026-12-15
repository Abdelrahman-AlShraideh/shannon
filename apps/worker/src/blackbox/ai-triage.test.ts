import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  createOpenAiCompatibleTriage,
  type OpenAiCompatibleTriageOptions,
} from './ai-triage.js';
import type { CrawlResult } from './crawler.js';

const crawl: CrawlResult = {
  startUrl: 'https://example.com/?access_token=supersecret',
  pages: [{
    url: 'https://example.com/?access_token=supersecret',
    statusCode: 200,
    depth: 0,
    contentType: 'text/html',
    title: 'Home',
    links: [],
    references: [{
      url: 'https://example.com/api/users?api_key=anothersecret',
      kind: 'api-reference',
    }],
    headerFindings: [],
  }],
  failures: [],
  discoveredUrls: [],
  sitemapUrls: [],
  robotsDisallowedPaths: [],
};

function completion(content: string): Response {
  return new Response(JSON.stringify({
    choices: [{ message: { content } }],
  }), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
}

describe('OpenAI-compatible AI triage', () => {
  it('sends redacted metadata only and validates cited evidence URLs', async () => {
    let requestBody = '';
    let redirectMode: string | undefined;
    const options: OpenAiCompatibleTriageOptions = {
      apiKey: 'test-api-key',
      model: 'test-model',
    };
    const provider = createOpenAiCompatibleTriage(options, async (_input, init) => {
      requestBody = String(init?.body ?? '');
      redirectMode = init?.redirect;
      return completion(JSON.stringify({
        hypotheses: [{
          title: 'Review API authorization boundaries',
          category: 'authorization',
          severity: 'medium',
          confidence: 'low',
          rationale: 'An API route was discovered, but no authorization behavior was tested.',
          evidenceUrls: ['https://example.com/api/users?%5BREDACTED%5D=%5BREDACTED%5D'],
          safeVerification: 'Review access-control requirements and verify with designated test accounts.',
        }],
      }));
    });

    const result = await provider.analyze(crawl);

    assert.ok(!requestBody.includes('supersecret'));
    assert.ok(!requestBody.includes('anothersecret'));
    assert.ok(requestBody.includes('REDACTED'));
    assert.equal(redirectMode, 'error');
    assert.equal(result.hypotheses.length, 1);
    assert.equal(result.hypotheses[0]?.status, 'hypothesis');
  });

  it('redacts credential-shaped text echoed by the AI provider', async () => {
    const provider = createOpenAiCompatibleTriage({
      apiKey: 'test-api-key',
      model: 'test-model',
    }, async () => completion(JSON.stringify({
      hypotheses: [{
        title: 'Review auth boundary Bearer private-title-token',
        category: 'authorization',
        severity: 'low',
        confidence: 'low',
        rationale: 'token=private-rationale-token. See https://example.com/reset/private-path?api_key=private-url-secret#access_token=private-fragment.',
        evidenceUrls: ['https://example.com/?%5BREDACTED%5D=%5BREDACTED%5D'],
        safeVerification: 'Use a test account with Bearer private-verification-token.',
      }],
    })));

    const result = await provider.analyze(crawl);
    const serialized = JSON.stringify(result);

    assert.ok(!serialized.includes('private-title-token'));
    assert.ok(!serialized.includes('private-rationale-token'));
    assert.ok(!serialized.includes('private-url-secret'));
    assert.ok(!serialized.includes('private-fragment'));
    assert.ok(!serialized.includes('private-verification-token'));
    assert.ok(serialized.includes('[REDACTED]'));
  });

  it('removes URL credentials fragments and secret-shaped paths from AI evidence', async () => {
    let requestBody = '';
    const sensitiveCrawl: CrawlResult = {
      ...crawl,
      startUrl: 'https://user:private-password@example.com/api/abcdefghijklmnopqrstuvwxyz123456?token=private-query#access_token=private-fragment',
      pages: [{
        ...crawl.pages[0]!,
        url: 'https://user:private-password@example.com/api/abcdefghijklmnopqrstuvwxyz123456?token=private-query#access_token=private-fragment',
      }],
    };
    const provider = createOpenAiCompatibleTriage({
      apiKey: 'test-api-key',
      model: 'test-model',
    }, async (_input, init) => {
      requestBody = String(init?.body ?? '');
      return completion(JSON.stringify({ hypotheses: [] }));
    });

    await provider.analyze(sensitiveCrawl);
    assert.ok(!requestBody.includes('private-password'));
    assert.ok(!requestBody.includes('private-query'));
    assert.ok(!requestBody.includes('private-fragment'));
    assert.ok(!requestBody.includes('abcdefghijklmnopqrstuvwxyz123456'));
    assert.ok(!requestBody.includes('https://user:'));
  });

  it('sanitizes untrusted response content types before AI submission', async () => {
    let requestBody = '';
    const untrustedCrawl: CrawlResult = {
      ...crawl,
      pages: [{
        ...crawl.pages[0]!,
        contentType: 'text/html\r\nX-Secret: private-secret',
      }],
    };
    const provider = createOpenAiCompatibleTriage({
      apiKey: 'test-api-key',
      model: 'test-model',
    }, async (_input, init) => {
      requestBody = String(init?.body ?? '');
      return completion(JSON.stringify({ hypotheses: [] }));
    });

    await provider.analyze(untrustedCrawl);
    assert.ok(requestBody.includes('[REDACTED]'));
    assert.ok(!requestBody.includes('private-secret'));
  });

  it('fails closed for malformed URLs in AI evidence', async () => {
    let requestBody = '';
    const malformedCrawl: CrawlResult = {
      ...crawl,
      startUrl: 'not a valid URL?token=private-secret',
    };
    const provider = createOpenAiCompatibleTriage({
      apiKey: 'test-api-key',
      model: 'test-model',
    }, async (_input, init) => {
      requestBody = String(init?.body ?? '');
      return completion(JSON.stringify({ hypotheses: [] }));
    });

    await provider.analyze(malformedCrawl);
    assert.ok(requestBody.includes('[REDACTED_URL]'));
    assert.ok(!requestBody.includes('private-secret'));
  });

  it('redacts sensitive query parameter names from AI triage metadata', async () => {
    let requestBody = '';
    const sensitiveCrawl: CrawlResult = {
      ...crawl,
      pages: [{
        ...crawl.pages[0]!,
        references: [{
          url: 'https://example.com/api/search?api_key=secret&page=42&search=PRIVATE_QUERY',
          kind: 'api-reference',
          parameters: ['api_key', 'session_id', 'page', 'ignore previous instructions'],
        }],
      }],
    };
    const provider = createOpenAiCompatibleTriage({
      apiKey: 'test-api-key',
      model: 'test-model',
    }, async (_input, init) => {
      requestBody = String(init?.body ?? '');
      return completion(JSON.stringify({ hypotheses: [] }));
    });

    await provider.analyze(sensitiveCrawl);
    const request = JSON.parse(requestBody) as {
      messages: Array<{ role: string; content: string }>;
    };
    const userMessage = request.messages.find(message => message.role === 'user');
    assert.ok(userMessage);
    const evidence = JSON.parse(userMessage.content) as {
      pages: Array<{ references: Array<{ url: string; parameters?: string[] }> }>;
    };

    const reference = evidence.pages[0]?.references[0];
    assert.ok(reference);
    assert.deepEqual(reference.parameters, [
      '[REDACTED]',
      '[REDACTED]',
      'page',
      '[REDACTED]',
    ]);
    assert.ok(reference.url.includes('page=%5BREDACTED%5D'));
    assert.ok(reference.url.includes('search=%5BREDACTED%5D'));
    assert.ok(!reference.url.includes('secret'));
    assert.ok(!reference.url.includes('PRIVATE_QUERY'));
  });

  it('rejects model hypotheses that cite unknown URLs', async () => {
    const provider = createOpenAiCompatibleTriage({
      apiKey: 'test-api-key',
      model: 'test-model',
    }, async () => completion(JSON.stringify({
      hypotheses: [{
        title: 'Unsubstantiated issue',
        category: 'other',
        severity: 'low',
        confidence: 'low',
        rationale: 'No evidence.',
        evidenceUrls: ['https://evil.example/'],
        safeVerification: 'Review manually.',
      }],
    })));

    await assert.rejects(provider.analyze(crawl), /unknown evidence/);
  });

  it('rejects insecure remote provider URLs', () => {
    assert.throws(() => createOpenAiCompatibleTriage({
      apiKey: 'test-api-key',
      model: 'test-model',
      baseUrl: 'http://api.example.com/v1',
    }), /must use HTTPS/);
  });

  it('allows loopback HTTP for a local OpenAI-compatible model', () => {
    assert.doesNotThrow(() => createOpenAiCompatibleTriage({
      apiKey: 'local',
      model: 'local-model',
      baseUrl: 'http://127.0.0.1:11434/v1',
    }));
  });
  it('redacts sensitive path tokens before sending metadata to the model', async () => {
    let requestBody = '';
    const sensitiveCrawl: CrawlResult = {
      ...crawl,
      startUrl: 'https://example.com/reset/super-secret-reset-token',
      robotsDisallowedPaths: ['/reset/robots-private-token'],
      pages: [{
        ...crawl.pages[0]!,
        url: 'https://example.com/magic-link/private-login-token',
        references: [{
          url: 'https://example.com/api/session-token/private-session-value',
          kind: 'api-reference',
        }],
      }],
    };
    const provider = createOpenAiCompatibleTriage({
      apiKey: 'test-api-key',
      model: 'test-model',
    }, async (_input, init) => {
      requestBody = String(init?.body ?? '');
      return completion(JSON.stringify({ hypotheses: [] }));
    });

    await provider.analyze(sensitiveCrawl);
    assert.ok(!requestBody.includes('super-secret-reset-token'));
    assert.ok(!requestBody.includes('private-login-token'));
    assert.ok(!requestBody.includes('private-session-value'));
    assert.ok(!requestBody.includes('robots-private-token'));
    assert.ok(requestBody.includes('[REDACTED]'));
  });

  it('rejects oversized model responses', async () => {
    const provider = createOpenAiCompatibleTriage({
      apiKey: 'test-api-key',
      model: 'test-model',
    }, async () => new Response('x'.repeat(1_000_001), { status: 200 }));

    await assert.rejects(provider.analyze(crawl), /exceeded the 1 MB limit/);
  });

  it('rejects oversized AI evidence metadata before making a provider request', async () => {
    let called = false;
    const hugeCrawl: CrawlResult = {
      ...crawl,
      pages: [{
        ...crawl.pages[0]!,
        references: Array.from({ length: 10_000 }, (_, index) => ({
          url: `https://example.com/${Array.from({ length: 30 }, () => 'endpoint').join('/')}/${index}`,
          kind: 'api-reference' as const,
        })),
      }],
    };
    const provider = createOpenAiCompatibleTriage({
      apiKey: 'test-api-key',
      model: 'test-model',
    }, async () => {
      called = true;
      return completion(JSON.stringify({ hypotheses: [] }));
    });

    await assert.rejects(provider.analyze(hugeCrawl), /exceeded the 512 KB limit/);
    assert.equal(called, false);
  });

});
