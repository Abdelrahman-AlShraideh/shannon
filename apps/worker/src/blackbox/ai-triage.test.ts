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
    const options: OpenAiCompatibleTriageOptions = {
      apiKey: 'test-api-key',
      model: 'test-model',
    };
    const provider = createOpenAiCompatibleTriage(options, async (_input, init) => {
      requestBody = String(init?.body ?? '');
      return completion(JSON.stringify({
        hypotheses: [{
          title: 'Review API authorization boundaries',
          category: 'authorization',
          severity: 'medium',
          confidence: 'low',
          rationale: 'An API route was discovered, but no authorization behavior was tested.',
          evidenceUrls: ['https://example.com/api/users?api_key=%5BREDACTED%5D'],
          safeVerification: 'Review access-control requirements and verify with designated test accounts.',
        }],
      }));
    });

    const result = await provider.analyze(crawl);

    assert.ok(!requestBody.includes('supersecret'));
    assert.ok(!requestBody.includes('anothersecret'));
    assert.ok(requestBody.includes('REDACTED'));
    assert.equal(result.hypotheses.length, 1);
    assert.equal(result.hypotheses[0]?.status, 'hypothesis');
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
});
