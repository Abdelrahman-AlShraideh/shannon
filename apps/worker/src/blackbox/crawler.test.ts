import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  crawlTarget,
  extractHtmlLinks,
  extractHtmlReferences,
  type SafeRequest,
} from './crawler.js';
import type { BlackboxScope } from './scope.js';
import type { SafeHttpResponse } from './safe-http-client.js';

const scope: BlackboxScope = {
  allowedHosts: ['example.com'],
  excludedHosts: [],
  allowedPorts: [80, 443],
  excludedPaths: ['/logout', '/admin'],
};

function htmlResponse(url: string, html: string): SafeHttpResponse {
  return {
    url,
    statusCode: 200,
    headers: { 'content-type': 'text/html; charset=utf-8' },
    body: Buffer.from(html),
    redirects: 0,
  };
}

describe('HTML link extraction', () => {
  it('resolves relative links, decodes HTML entities, and ignores non-HTTP schemes', () => {
    const links = extractHtmlLinks(
      '<a href="/account">Account</a><a href="../help?a=1&amp;b=2">Help</a><a href="javascript:alert(1)">bad</a><a href="#section">same page</a>',
      'https://example.com/docs/index.html',
    );

    assert.deepEqual(links, [
      'https://example.com/account',
      'https://example.com/help?a=1&b=2',
    ]);
  });

  it('normalizes untrusted form method attributes to safe HTTP tokens', () => {
    const references = extractHtmlReferences(
      '<form method="POST|IGNORE PREVIOUS INSTRUCTIONS" action="/submit"><input name="q"></form>',
      'https://example.com/',
    );

    assert.equal(references[0]?.method, 'GET');
    assert.deepEqual(references[0]?.parameters, ['q']);
  });

  it('ignores malformed links and deduplicates equivalent hrefs', () => {
    const links = extractHtmlLinks(
      '<a href="/x">one</a><a href="/x#part">two</a><a href="http://[invalid">bad</a>',
      'https://example.com/',
    );

    assert.deepEqual(links, ['https://example.com/x']);
  });

  it('resolves relative references against the document base href', () => {
    const references = extractHtmlReferences(
      '<base href="/app/"><a href="users">Users</a><form action="search"><input name="q"></form><script src="assets/app.js"></script>',
      'https://example.com/index.html',
    );

    assert.deepEqual(references, [
      { url: 'https://example.com/app/users', kind: 'navigation' },
      { url: 'https://example.com/app/search', kind: 'form', method: 'GET', parameters: ['q'] },
      { url: 'https://example.com/app/assets/app.js', kind: 'script' },
    ]);
  });

  it('passively inventories query parameter names on navigation and API references', () => {
    const references = extractHtmlReferences(
      '<a href="/search?q=shannon&page=2">Search</a><script>fetch("/api/users?limit=10&sort=name")</script>',
      'https://example.com/',
    );

    assert.deepEqual(references, [
      { url: 'https://example.com/search?q=shannon&page=2', kind: 'navigation', parameters: ['page', 'q'] },
      { url: 'https://example.com/api/users?limit=10&sort=name', kind: 'api-reference', method: 'GET', parameters: ['limit', 'sort'] },
    ]);
  });

  it('records forms, scripts, and API route references without submitting or fetching them', () => {
    const references = extractHtmlReferences(
      '<form action="/search" method="post"><input name="q"><input name="page" type="number"></form><script src="/assets/app.js"></script><script>const endpoint = "/api/v1/users"</script>',
      'https://example.com/',
    );

    assert.deepEqual(references, [
      { url: 'https://example.com/search', kind: 'form', method: 'POST', parameters: ['page', 'q'] },
      { url: 'https://example.com/assets/app.js', kind: 'script' },
      { url: 'https://example.com/api/v1/users', kind: 'api-reference' },
    ]);
  });
  it('extracts static fetch, axios, and XMLHttpRequest API calls from inline SPA scripts', () => {
    const references = extractHtmlReferences(
      "<script>fetch('/api/profile'); axios.post('/graphql', {}); request.open('GET', '/v1/catalog'); fetch('/api/update', { method: 'POST' }); fetch(`/api/users/${userId}`);</script>",
      'https://example.com/app/',
    );

    assert.deepEqual(references, [
      { url: 'https://example.com/api/profile', kind: 'api-reference', method: 'GET' },
      { url: 'https://example.com/api/update', kind: 'api-reference', method: 'POST' },
      { url: 'https://example.com/graphql', kind: 'api-reference', method: 'POST' },
      { url: 'https://example.com/v1/catalog', kind: 'api-reference', method: 'GET' },
    ]);
  });
});

describe('Scope-aware crawler', () => {
  it('crawls only in-scope links and never fetches excluded paths', async () => {
    const requested: string[] = [];
    const request: SafeRequest = async (url) => {
      requested.push(url);

      if (url === 'https://example.com/') {
        return htmlResponse(url,
          '<title>Home</title><a href="/about">About</a><a href="https://outside.example/">Outside</a><a href="/logout">Logout</a>');
      }

      return htmlResponse(url, '<title>About</title>');
    };

    const result = await crawlTarget('https://example.com/', scope, {
      maxPages: 10,
      maxDepth: 2,
    }, request);

    assert.deepEqual(requested, [
      'https://example.com/',
      'https://example.com/about',
    ]);
    assert.equal(result.pages.length, 2);
    assert.equal(result.pages[0]?.title, 'Home');
    assert.deepEqual(result.discoveredUrls, ['https://example.com/about']);
    assert.equal(result.failures.length, 0);
  });

  it('never forwards authentication headers to a different explicitly allowed origin', async () => {
    const requested: Array<{ url: string; headers?: Readonly<Record<string, string>> }> = [];
    const multiHostScope: BlackboxScope = {
      ...scope,
      allowedHosts: ['example.com', 'api.example.com'],
    };
    const request: SafeRequest = async (url, _scope, options) => {
      requested.push({ url, headers: options?.headers ?? {} });
      return htmlResponse(url, url.endsWith('/') ? '<a href="https://api.example.com/profile">API</a>' : '<title>API</title>');
    };

    await crawlTarget('https://example.com/', multiHostScope, {
      headers: { authorization: 'Bearer test-token' },
    }, request);

    assert.deepEqual(requested.map(item => item.url), [
      'https://example.com/',
      'https://api.example.com/profile',
    ]);
    assert.deepEqual(requested[0]?.headers, { authorization: 'Bearer test-token' });
    assert.deepEqual(requested[1]?.headers, {});
  });
  it('passes cookie state only to the starting origin and skips state-changing links', async () => {
    const observed: Array<{ url: string; cookieCount: number }> = [];
    const multiHostScope: BlackboxScope = {
      ...scope,
      allowedHosts: ['example.com', 'api.example.com'],
    };
    const request: SafeRequest = async (url, _scope, options) => {
      observed.push({ url, cookieCount: options?.cookies?.length ?? 0 });
      return htmlResponse(
        url,
        url.endsWith('/')
          ? '<a href="/profile">Profile</a><a href="/logout">Logout</a><a href="https://api.example.com/data">API</a>'
          : '<title>Page</title>',
      );
    };

    await crawlTarget('https://example.com/', multiHostScope, {
      cookies: [{
        name: 'session',
        value: 'test-session',
        domain: '.example.com',
        path: '/',
        expires: -1,
        secure: true,
      }],
    }, request);

    assert.deepEqual(observed, [
      { url: 'https://example.com/', cookieCount: 1 },
      { url: 'https://example.com/profile', cookieCount: 1 },
      { url: 'https://api.example.com/data', cookieCount: 0 },
    ]);
  });

  it('fetches only bounded same-origin JavaScript assets when script discovery is enabled', async () => {
    const requested: string[] = [];
    const request: SafeRequest = async url => {
      requested.push(url);
      if (url.endsWith('/')) {
        return htmlResponse(url, '<script src="/assets/app.js"></script><script src="https://third-party.example/lib.js"></script><script src="/assets/redirect.js"></script>');
      }
      return {
        url: url.endsWith('/redirect.js') ? 'https://outside.example/redirect.js' : url,
        statusCode: 200,
        headers: { 'content-type': 'application/javascript' },
        body: Buffer.from(url.endsWith('/redirect.js') ? "fetch('/api/leak');" : "fetch('/api/profile'); axios.post('/graphql', {});"),
        redirects: url.endsWith('/redirect.js') ? 1 : 0,
      };
    };

    const result = await crawlTarget('https://example.com/', scope, { discoverScripts: true }, request);
    assert.deepEqual(requested, ['https://example.com/', 'https://example.com/assets/app.js', 'https://example.com/assets/redirect.js']);
    assert.ok(result.pages[0]?.references.some(reference => reference.url === 'https://example.com/api/profile' && reference.method === 'GET'));
    assert.ok(result.pages[0]?.references.some(reference => reference.url === 'https://example.com/graphql' && reference.method === 'POST'));
    assert.ok(!result.pages[0]?.references.some(reference => reference.url.includes('/api/leak')));
  });
  it('detects a referenced public source map without retaining source names or code', async () => {
    const requested: string[] = [];
    const sourceText = 'private-original-source-file.ts';
    const request: SafeRequest = async url => {
      requested.push(url);
      if (url.endsWith('/')) return htmlResponse(url, '<script src="/assets/app.js"></script>');
      if (url.endsWith('/app.js')) {
        return {
          url,
          statusCode: 200,
          headers: { 'content-type': 'application/javascript' },
          body: Buffer.from('console.log("app");\\n//# sourceMappingURL=app.js.map'),
          redirects: 0,
        };
      }
      return {
        url,
        statusCode: 200,
        headers: { 'content-type': 'application/json' },
        body: Buffer.from(JSON.stringify({ version: 3, sources: [sourceText], names: [], mappings: 'AAAA' })),
        redirects: 0,
      };
    };

    const result = await crawlTarget('https://example.com/', scope, { discoverScripts: true }, request);
    const serialized = JSON.stringify(result);

    assert.deepEqual(requested, [
      'https://example.com/',
      'https://example.com/assets/app.js',
      'https://example.com/assets/app.js.map',
    ]);
    assert.ok(result.pages[0]?.headerFindings.some(finding => finding.id === 'public-source-map'));
    assert.ok(!serialized.includes(sourceText));
    assert.ok(!serialized.includes('AAAA'));
  });

  it('does not start a request when the crawl has already been cancelled', async () => {
    const controller = new AbortController();
    controller.abort(new Error('caller cancelled'));
    let calls = 0;
    const request: SafeRequest = async url => {
      calls++;
      return htmlResponse(url, '<html></html>');
    };

    const result = await crawlTarget('https://example.com/', scope, {
      signal: controller.signal,
    }, request);

    assert.equal(calls, 0);
    assert.ok(result.failures.some(failure => failure.message === 'Crawl was cancelled by the caller.'));
  });

  it('enforces one total time budget across sequential page requests', async () => {
    let calls = 0;
    const request: SafeRequest = async url => {
      calls++;
      await new Promise(resolve => setTimeout(resolve, 15));
      return htmlResponse(url, '<html><body><a href="/next">Next</a></body></html>');
    };

    const result = await crawlTarget('https://example.com/', scope, {
      maxPages: 2,
      maxDurationMs: 5,
    }, request);

    assert.equal(calls, 1);
    assert.ok(result.failures.some(failure => failure.message === 'Crawl exceeded its total duration limit.'));
  });

  it('inventories same-origin OpenAPI paths without requesting discovered operations', async () => {
    const requested: Array<{ url: string; method: string; maxResponseBytes: number }> = [];
    const spec = {
      openapi: '3.1.0',
      paths: {
        '/api/users/{user_id}': {
          parameters: [{ name: 'user_id', in: 'path' }],
          get: { parameters: [{ name: 'search', in: 'query' }] },
          post: { parameters: [{ name: 'password', in: 'query' }] },
        },
        'https://outside.example/steal': {
          get: {},
        },
      },
    };
    const request: SafeRequest = async (url, _scope, options) => {
      requested.push({ url, method: options?.method ?? 'GET', maxResponseBytes: options?.maxResponseBytes ?? 0 });
      if (url.endsWith('/')) return htmlResponse(url, '<html><body>API</body></html>');
      if (url.endsWith('/openapi.json')) {
        return {
          url,
          statusCode: 200,
          headers: { 'content-type': 'application/json' },
          body: Buffer.from(JSON.stringify(spec)),
          redirects: 0,
        };
      }
      if (url.endsWith('/swagger.json')) {
        return {
          url: 'https://outside.example/swagger.json',
          statusCode: 200,
          headers: { 'content-type': 'application/json' },
          body: Buffer.from(JSON.stringify({ paths: { '/redirected-endpoint': { get: {} } } })),
          redirects: 1,
        };
      }
      return { url, statusCode: 404, headers: {}, body: Buffer.alloc(0), redirects: 0 };
    };

    const result = await crawlTarget('https://example.com/', scope, {
      maxPages: 1,
      discoverOpenApi: true,
    }, request);
    const references = result.pages[0]?.references ?? [];

    assert.ok(references.some(reference =>
      reference.url === 'https://example.com/api/users/%7Buser_id%7D' &&
      reference.method === 'GET' &&
      reference.parameters?.includes('search') &&
      reference.parameters.includes('user_id'),
    ));
    assert.ok(references.some(reference =>
      reference.url === 'https://example.com/api/users/%7Buser_id%7D' &&
      reference.method === 'POST',
    ));
    assert.ok(!references.some(reference => reference.url.includes('outside.example')));
    assert.ok(!references.some(reference => reference.url.includes('/redirected-endpoint')));
    assert.equal(requested.length, 6);
    assert.ok(requested.every(item => item.method === 'GET'));
    assert.ok(!requested.some(item => item.url.includes('/api/users')));
    assert.ok(requested.filter(item => !item.url.endsWith('/')).every(item => item.maxResponseBytes === 512_000));
  });

  it('discovers bounded same-origin OpenAPI references without invoking documented methods', async () => {
    const requested: Array<{ url: string; method: string; maxResponseBytes?: number }> = [];
    const openApi = {
      openapi: '3.0.0',
      paths: {
        '/api/users': {
          get: {
            parameters: [
              { name: 'q', in: 'query' },
              { name: 'api_key', in: 'query' },
            ],
          },
          post: {
            parameters: [{ name: 'user_id', in: 'path' }],
          },
        },
        'https://outside.example/collect': { get: {} },
      },
    };
    const request: SafeRequest = async (url, _scope, options) => {
      requested.push({
        url,
        method: options?.method ?? 'GET',
        ...(options?.maxResponseBytes !== undefined && { maxResponseBytes: options.maxResponseBytes }),
      });
      if (url === 'https://example.com/openapi.json') {
        return {
          url,
          statusCode: 200,
          headers: { 'content-type': 'application/json' },
          body: Buffer.from(JSON.stringify(openApi)),
          redirects: 0,
        };
      }
      if (url === 'https://example.com/') return htmlResponse(url, '<title>Home</title>');
      return { ...htmlResponse(url, ''), statusCode: 404 };
    };

    const result = await crawlTarget('https://example.com/', scope, { discoverOpenApi: true }, request);
    const apiReferences = result.pages[0]?.references.filter(reference => reference.kind === 'api-reference') ?? [];

    assert.ok(apiReferences.some(reference => reference.url === 'https://example.com/api/users' && reference.method === 'GET'));
    assert.ok(apiReferences.some(reference => reference.url === 'https://example.com/api/users' && reference.method === 'POST'));
    assert.ok(apiReferences.some(reference => reference.parameters?.includes('api_key')));
    assert.ok(!apiReferences.some(reference => reference.url.includes('outside.example')));
    assert.equal(requested.length, 6);
    assert.ok(requested.every(entry => entry.method === 'GET'));
    assert.ok(requested.filter(entry => entry.url !== 'https://example.com/').every(entry => entry.maxResponseBytes === 512_000));
  });

  it('caps OpenAPI references across documents at 500', async () => {
    const paths = Object.fromEntries(
      Array.from({ length: 600 }, (_, index) => [`/api/resource-${index}`, { get: {} }]),
    );
    const request: SafeRequest = async url => {
      if (url.endsWith('/')) return htmlResponse(url, '<html></html>');
      if (url.endsWith('/openapi.json')) {
        return {
          url,
          statusCode: 200,
          headers: { 'content-type': 'application/json' },
          body: Buffer.from(JSON.stringify({ paths })),
          redirects: 0,
        };
      }
      return { url, statusCode: 404, headers: {}, body: Buffer.alloc(0), redirects: 0 };
    };

    const result = await crawlTarget('https://example.com/', scope, {
      maxPages: 1,
      discoverOpenApi: true,
    }, request);
    const apiReferences = result.pages[0]?.references.filter(reference => reference.kind === 'api-reference') ?? [];

    assert.equal(apiReferences.length, 500);
  });

  it('sends OPTIONS only when requested and records advertised methods', async () => {
    const methods: string[] = [];
    const request: SafeRequest = async (url, _scope, options) => {
      const method = options?.method ?? 'GET';
      methods.push(method);
      if (method === 'OPTIONS') {
        return {
          ...htmlResponse(url, ''),
          headers: { allow: 'GET, PUT, DELETE' },
        };
      }
      return htmlResponse(url, '<title>Home</title>');
    };

    const result = await crawlTarget('https://example.com/', scope, {
      probeOptions: true,
    }, request);

    assert.deepEqual(methods, ['GET', 'OPTIONS']);
    assert.deepEqual(result.pages[0]?.allowedMethods, ['DELETE', 'GET', 'PUT']);
    assert.ok(result.pages[0]?.headerFindings.some(
      finding => finding.id === 'potentially-sensitive-http-methods-advertised',
    ));
  });

  it('discovers only in-scope URLs from robots.txt sitemaps when enabled', async () => {
    const requested: string[] = [];
    const request: SafeRequest = async url => {
      requested.push(url);
      if (url.endsWith('/robots.txt')) {
        return {
          url,
          statusCode: 200,
          headers: { 'content-type': 'text/plain' },
          body: Buffer.from('User-agent: *\nDisallow: /private\nSitemap: /sitemap.xml'),
          redirects: 0,
        };
      }
      if (url.endsWith('/sitemap.xml')) {
        return {
          url,
          statusCode: 200,
          headers: { 'content-type': 'application/xml' },
          body: Buffer.from('<urlset><url><loc>https://example.com/public</loc></url><url><loc>https://example.com/private/secret</loc></url><url><loc>https://outside.example/hidden</loc></url></urlset>'),
          redirects: 0,
        };
      }
      return htmlResponse(url, '<title>Page</title>');
    };

    const result = await crawlTarget('https://example.com/', scope, {
      maxPages: 5,
      maxDepth: 1,
      discoverSitemaps: true,
    }, request);

    assert.ok(requested.includes('https://example.com/robots.txt'));
    assert.ok(requested.includes('https://example.com/sitemap.xml'));
    assert.ok(requested.includes('https://example.com/public'));
    assert.ok(!requested.includes('https://outside.example/hidden'));
    assert.ok(!requested.includes('https://example.com/private/secret'));
    assert.deepEqual(result.sitemapUrls, ['https://example.com/public']);
    assert.deepEqual(result.robotsDisallowedPaths, ['/private']);
  });

  it('does not fetch sitemap URLs when max depth is zero', async () => {
    const requested: string[] = [];
    const request: SafeRequest = async url => {
      requested.push(url);
      if (url.endsWith('/robots.txt')) {
        return {
          url,
          statusCode: 200,
          headers: { 'content-type': 'text/plain' },
          body: Buffer.from('Sitemap: /sitemap.xml'),
          redirects: 0,
        };
      }
      if (url.endsWith('/sitemap.xml')) {
        return {
          url,
          statusCode: 200,
          headers: { 'content-type': 'application/xml' },
          body: Buffer.from('<urlset><url><loc>https://example.com/public</loc></url></urlset>'),
          redirects: 0,
        };
      }
      return htmlResponse(url, '<title>Home</title>');
    };

    const result = await crawlTarget('https://example.com/', scope, {
      maxPages: 5,
      maxDepth: 0,
      discoverSitemaps: true,
    }, request);

    assert.ok(result.sitemapUrls.includes('https://example.com/public'));
    assert.ok(!requested.includes('https://example.com/public'));
  });

  it('rejects potentially state-changing start URLs without credentials', async () => {
    let called = false;
    const request: SafeRequest = async url => {
      called = true;
      return htmlResponse(url, '<a href="/profile">Profile</a>');
    };

    await assert.rejects(
      crawlTarget('https://example.com/delete', { ...scope, excludedPaths: [] }, {}, request),
      /potentially state-changing/,
    );
    assert.equal(called, false);
  });

  it('skips logout and delete links during unauthenticated crawling', async () => {
    const requested: string[] = [];
    const request: SafeRequest = async url => {
      requested.push(url);
      return htmlResponse(
        url,
        '<a href="/logout">Logout</a><a href="/delete/account">Delete</a><a href="/profile">Profile</a>',
      );
    };

    await crawlTarget('https://example.com/', { ...scope, excludedPaths: [] }, {
      maxPages: 5,
    }, request);

    assert.ok(!requested.includes('https://example.com/logout'));
    assert.ok(!requested.includes('https://example.com/delete/account'));
    assert.ok(requested.includes('https://example.com/profile'));
  });

  it('honors page and depth limits', async () => {
    const requested: string[] = [];
    const request: SafeRequest = async (url) => {
      requested.push(url);
      const pathname = new URL(url).pathname;
      const next = pathname === '/' ? '/a' : pathname === '/a' ? '/b' : '/c';
      return htmlResponse(url, `<a href="${next}">next</a>`);
    };

    const result = await crawlTarget('https://example.com/', scope, {
      maxPages: 2,
      maxDepth: 5,
    }, request);

    assert.equal(requested.length, 2);
    assert.equal(result.pages.length, 2);
    assert.ok(!requested.includes('https://example.com/c'));
  });

  it('records request failures and continues with queued pages', async () => {
    const requested: string[] = [];
    const request: SafeRequest = async (url) => {
      requested.push(url);
      if (url.endsWith('/missing')) {
        throw Object.assign(new Error('simulated failure'), { code: 'REQUEST_FAILED' });
      }
      if (url.endsWith('/')) {
        return htmlResponse(url, '<a href="/missing">Missing</a><a href="/good">Good</a>');
      }
      return htmlResponse(url, '<title>Recovered</title>');
    };

    const result = await crawlTarget('https://example.com/', scope, {
      maxPages: 5,
      maxDepth: 1,
    }, request);

    assert.equal(result.failures.length, 1);
    assert.equal(result.failures[0]?.code, 'REQUEST_FAILED');
    assert.equal(requested.length, 3);
    assert.ok(result.pages.some(page => page.url.endsWith('/good')));
  });

  it('rejects an out-of-scope start URL before making a request', async () => {
    let called = false;
    const request: SafeRequest = async () => {
      called = true;
      return htmlResponse('https://example.com/', '');
    };

    await assert.rejects(
      crawlTarget('https://outside.example/', scope, {}, request),
      /Crawl start URL rejected by scope/,
    );
    assert.equal(called, false);
  });

  it('rejects invalid crawler limits', async () => {
    const request: SafeRequest = async () => htmlResponse('https://example.com/', '');
    await assert.rejects(
      crawlTarget('https://example.com/', scope, { maxPages: 101 }, request),
      /Invalid crawl limits/,
    );
    await assert.rejects(
      crawlTarget('https://example.com/', scope, { timeoutMs: 120_001 }, request),
      /Invalid crawl limits/,
    );
    await assert.rejects(
      crawlTarget('https://example.com/', scope, { maxResponseBytes: 10_000_001 }, request),
      /Invalid crawl limits/,
    );
  });
});
