import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { discoverWithPlaywright } from './browser-discovery.js';

describe('Scoped Playwright browser discovery', () => {
  it('loads an isolated state file, applies a read-only same-origin route guard, and returns bounded results', async () => {
    const calls: string[][] = [];
    const runCli = async (args: readonly string[]): Promise<string> => {
      calls.push([...args]);
      if (args.includes('run-code')) {
        return JSON.stringify({
          pages: [{
            url: 'https://example.com/',
            statusCode: 200,
            depth: 0,
            contentType: 'text/html',
            links: ['https://example.com/account'],
            references: [{ url: 'https://example.com/account', kind: 'navigation' }],
            headerFindings: [],
          }],
          failures: [],
          discoveredUrls: ['https://example.com/', 'https://example.com/account'],
        });
      }
      return '';
    };

    const result = await discoverWithPlaywright(
      'https://example.com/',
      '/private/filtered-state.json',
      { maxPages: 12, maxDepth: 3, maxDurationMs: 60_000 },
      runCli,
    );

    assert.equal(result.pages.length, 1);
    assert.deepEqual(result.discoveredUrls, ['https://example.com/', 'https://example.com/account']);
    assert.ok(calls.some(args => args.includes('state-load') && args.includes('/private/filtered-state.json')));
    assert.ok(calls.some(args => args.includes('close')));
    const script = calls.find(args => args.includes('run-code'))?.at(-1) ?? '';
    assert.match(script, /requestUrl\.origin !== targetOrigin/u);
    assert.match(script, /\['GET', 'HEAD', 'OPTIONS'\]/u);
    assert.match(script, /isPotentiallyStateChangingUrl\(requestUrl\)/u);
    assert.match(script, /pageLimit = 12/u);
    assert.match(script, /requestCount > requestLimit/u);
    assert.match(script, /depthLimit = 3/u);
    assert.match(script, /logout\|logoff\|signout/u);
  });

  it('enforces allowed and excluded paths before browser requests and on returned data', async () => {
    let script = '';
    const result = await discoverWithPlaywright(
      'https://example.com/allowed/start',
      '/private/state.json',
      {
        scope: {
          allowedHosts: ['example.com'],
          allowedPorts: [443],
          allowedPaths: ['/allowed'],
          excludedPaths: ['/allowed/private'],
        },
      },
      async args => {
        if (args.includes('run-code')) {
          script = args.at(-1) ?? '';
          return JSON.stringify({
            pages: [
              { url: 'https://example.com/allowed/start', statusCode: 200, depth: 0, links: [], references: [] },
              { url: 'https://example.com/outside', statusCode: 200, depth: 1, links: [], references: [] },
              { url: 'https://example.com/allowed/private/profile', statusCode: 200, depth: 1, links: [], references: [] },
            ],
            failures: [],
            discoveredUrls: [
              'https://example.com/allowed/start',
              'https://example.com/outside',
              'https://example.com/allowed/private/profile',
            ],
          });
        }
        return '';
      },
    );

    assert.deepEqual(result.pages.map(page => page.url), ['https://example.com/allowed/start']);
    assert.deepEqual(result.discoveredUrls, ['https://example.com/allowed/start']);
    assert.match(script, /browserScopeAllowsPath\(requestUrl\.pathname/u);
    assert.ok(script.includes('"allowedPaths":["/allowed"]'));
  });

  it('fails closed for invalid targets and out-of-range limits', async () => {
    await assert.rejects(discoverWithPlaywright('file:///etc/passwd', '/state.json'), /credential-free HTTP\(S\)/);
    await assert.rejects(discoverWithPlaywright('https://example.com', '/state.json', { maxPages: 101 }), /invalid bounded limit/);
    await assert.rejects(discoverWithPlaywright('https://user:pass@example.com', '/state.json'), /credential-free HTTP\(S\)/);
  });

  it('returns generic failures without exposing CLI diagnostics', async () => {
    const calls: string[][] = [];
    const result = await discoverWithPlaywright(
      'https://example.com/',
      '/private/state.json',
      {},
      async args => {
        calls.push([...args]);
        if (args.includes('open')) throw new Error('secret browser process output');
        return '';
      },
    );
    assert.equal(result.pages.length, 0);
    assert.equal(result.failures[0]?.message, 'Browser discovery failed or exceeded its safety budget.');
    assert.doesNotMatch(JSON.stringify(result), /secret browser process output/);
    assert.ok(calls.some(args => args.includes('close')), 'cleanup should run even if opening the browser fails');
  });
});
