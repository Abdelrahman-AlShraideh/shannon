import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { createCodexCliFetch, extractCodexFinalMessage } from './codex-cli-provider.js';
import { createCodexCliSecurityAgent, createCodexCliTriage } from './codex-cli-ai.js';
import type { CrawlResult } from './crawler.js';

describe('Codex CLI account-backed AI provider', () => {
  it('extracts only a completed final assistant message from JSONL events', () => {
    const output = [
      JSON.stringify({ type: 'thread.started', thread_id: 'thread-1' }),
      JSON.stringify({ type: 'item.completed', item: { type: 'agent_message', text: '{"checks":[]}' } }),
      JSON.stringify({ type: 'turn.completed', turn: { status: 'completed' } }),
    ].join('\n');

    assert.equal(extractCodexFinalMessage(output), '{"checks":[]}');
    assert.throws(() => extractCodexFinalMessage(output.replace('"completed"', '"failed"')), /completed assistant response/u);
  });

  it('sends constrained prompts to the Codex CLI runner without leaking API auth headers', async () => {
    let prompt = '';
    const fetcher = createCodexCliFetch({}, async (input, options) => {
      prompt = input;
      assert.equal(options.executable, 'codex');
      assert.match(input, /Do not use tools, shell commands, web search/u);
      return '{"checks":[]}';
    });
    const response = await fetcher('https://api.openai.com/v1/chat/completions', {
      method: 'POST',
      headers: { authorization: 'Bearer fake-api-key' },
      body: JSON.stringify({
        messages: [
          { role: 'system', content: 'Return safe JSON.' },
          { role: 'user', content: '{"targets":[]}' },
        ],
      }),
    });

    assert.equal(response.status, 200);
    assert.ok(prompt.includes('{"targets":[]}'));
    assert.ok(!prompt.includes('fake-api-key'));
    assert.deepEqual(await response.json(), { choices: [{ message: { content: '{"checks":[]}' } }] });
  });

  it('adapts Codex output through the same strict security-agent plan parser', async () => {
    let calls = 0;
    const agent = createCodexCliSecurityAgent({}, async () => {
      calls++;
      return '{"checks":[]}';
    });

    assert.deepEqual(await agent.planChecks([]), []);
    assert.equal(calls, 1);
  });

  it('adapts Codex output through the same strict AI triage parser', async () => {
    const crawl: CrawlResult = {
      startUrl: 'https://example.com/',
      pages: [],
      failures: [],
      discoveredUrls: [],
      sitemapUrls: [],
      robotsDisallowedPaths: [],
    };
    const provider = createCodexCliTriage({}, async prompt => {
      assert.match(prompt, /untrusted website-derived input/u);
      return '{"hypotheses":[]}';
    });

    const result = await provider.analyze(crawl);
    assert.equal(result.hypotheses.length, 0);
    assert.equal(result.model, 'codex-cli');
  });

  it('rejects oversized inputs and invalid model names before launching Codex', async () => {
    let calls = 0;
    assert.throws(() => createCodexCliFetch({ model: 'invalid model name' }, async () => {
      calls++;
      return '{"checks":[]}';
    }), /provider options are invalid/u);
    const fetcher = createCodexCliFetch({}, async () => {
      calls++;
      return '{"checks":[]}';
    });
    const response = await fetcher('https://example.com', {
      method: 'POST',
      body: 'x'.repeat(1_000_001),
    });
    assert.equal(response.status, 400);
    assert.equal(calls, 0);
  });
});
