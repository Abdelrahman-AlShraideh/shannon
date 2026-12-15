import { describe, it, mock } from 'node:test';
import http from 'node:http';
import https from 'node:https';
import { EventEmitter } from 'node:events';
import assert from 'node:assert/strict';

import {
  createSafeHttpClient,
  SafeHttpError,
  safeNodeHttpTransport,
  type SafeHttpTransport,
} from './safe-http-client.js';

import type { BlackboxScope } from './scope.js';

const scope: BlackboxScope = {
  allowedHosts: ['example.com'],
  excludedHosts: [],
  allowedPorts: [80, 443],
  excludedPaths: ['/admin'],
};

const resolver = async () => [
  { address: '93.184.216.34', family: 4 },
];

function response(
  statusCode = 200,
  body = 'OK',
  headers: Record<string, string> = {},
) {
  return {
    url: 'https://example.com/',
    statusCode,
    headers,
    body: Buffer.from(body),
  };
}


describe('Node HTTP Transport', () => {
  it('performs a real request through the validated pinned address', async () => {
    const server = http.createServer((request, response) => {
      assert.equal(request.method, 'GET');
      assert.equal(request.url, '/health');
      response.writeHead(200, { 'content-type': 'text/plain' });
      response.end('pinned local transport OK');
    });

    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    const address = server.address();
    if (!address || typeof address === 'string') {
      await new Promise<void>(resolve => server.close(() => resolve()));
      throw new Error('Local test server did not expose a TCP address.');
    }

    try {
      const result = await safeNodeHttpTransport(
        {
          url: new URL(`http://example.com:${address.port}/health`),
          address: '127.0.0.1',
          family: 4,
        },
        'GET',
        1000,
        1024,
        new AbortController().signal,
      );

      assert.equal(result.statusCode, 200);
      assert.equal(result.body.toString(), 'pinned local transport OK');
    } finally {
      await new Promise<void>(resolve => server.close(() => resolve()));
    }
  });

  it('pins HTTP lookup to the validated IP for both lookup modes', async () => {
    const requestMock = mock.method(http, 'request', ((...args: any[]) => {
      const options = args[1];
      const onResponse = args[2];
      const request = new EventEmitter() as EventEmitter & {
        setTimeout: (ms: number, callback: () => void) => void;
        end: () => void;
        destroy: (error?: Error) => void;
      };

      request.setTimeout = () => {};
      request.destroy = error => {
        if (error) queueMicrotask(() => request.emit('error', error));
      };
      request.end = () => {
        options.lookup('example.com', {}, (error: Error | null, address: string, family: number) => {
          assert.equal(error, null);
          assert.equal(address, '93.184.216.34');
          assert.equal(family, 4);
        });

        options.lookup('example.com', { all: true }, (error: Error | null, addresses: Array<{address: string; family: number}>) => {
          assert.equal(error, null);
          assert.deepEqual(addresses, [{ address: '93.184.216.34', family: 4 }]);
        });

        const response = new EventEmitter() as EventEmitter & {
          statusCode: number;
          headers: Record<string, string>;
        };
        response.statusCode = 200;
        response.headers = {};
        queueMicrotask(() => {
          onResponse(response);
          response.emit('data', Buffer.from('OK'));
          response.emit('end');
        });
      };

      return request;
    }) as never);

    try {
      const result = await safeNodeHttpTransport(
        {
          url: new URL('http://example.com/'),
          address: '93.184.216.34',
          family: 4,
        },
        'GET',
        1000,
        1024,
        new AbortController().signal,
      );

      assert.equal(result.statusCode, 200);
      assert.equal(result.body.toString(), 'OK');
      assert.equal(requestMock.mock.callCount(), 1);
    } finally {
      mock.restoreAll();
    }
  });

  it('adds approved authentication headers to the Node request', async () => {
    let capturedHeaders: Record<string, string> | undefined;

    mock.method(https, 'request', ((...args: any[]) => {
      capturedHeaders = args[1].headers;
      const onResponse = args[2];
      const request = new EventEmitter() as EventEmitter & {
        setTimeout: (ms: number, callback: () => void) => void;
        end: () => void;
        destroy: (error?: Error) => void;
      };
      request.setTimeout = () => {};
      request.destroy = error => {
        if (error) queueMicrotask(() => request.emit('error', error));
      };
      request.end = () => {
        const response = new EventEmitter() as EventEmitter & {
          statusCode: number;
          headers: Record<string, string>;
        };
        response.statusCode = 200;
        response.headers = {};
        queueMicrotask(() => {
          onResponse(response);
          response.emit('end');
        });
      };
      return request;
    }) as never);

    try {
      await safeNodeHttpTransport(
        {
          url: new URL('https://example.com/'),
          address: '93.184.216.34',
          family: 4,
        },
        'GET',
        1000,
        1024,
        new AbortController().signal,
        { authorization: 'Bearer test-token' },
      );
      assert.equal(capturedHeaders?.authorization, 'Bearer test-token');
    } finally {
      mock.restoreAll();
    }
  });

  it('keeps HTTPS certificate verification and hostname SNI enabled', async () => {
    let capturedOptions: any;

    mock.method(https, 'request', ((...args: any[]) => {
      capturedOptions = args[1];
      const onResponse = args[2];
      const request = new EventEmitter() as EventEmitter & {
        setTimeout: (ms: number, callback: () => void) => void;
        end: () => void;
        destroy: (error?: Error) => void;
      };

      request.setTimeout = () => {};
      request.destroy = error => {
        if (error) queueMicrotask(() => request.emit('error', error));
      };
      request.end = () => {
        const response = new EventEmitter() as EventEmitter & {
          statusCode: number;
          headers: Record<string, string>;
        };
        response.statusCode = 200;
        response.headers = {};
        queueMicrotask(() => {
          onResponse(response);
          response.emit('data', Buffer.from('TLS OK'));
          response.emit('end');
        });
      };

      return request;
    }) as never);

    try {
      await safeNodeHttpTransport(
        {
          url: new URL('https://example.com/'),
          address: '93.184.216.34',
          family: 4,
        },
        'GET',
        1000,
        1024,
        new AbortController().signal,
      );

      assert.equal(capturedOptions.servername, 'example.com');
      assert.equal(capturedOptions.rejectUnauthorized, true);
    } finally {
      mock.restoreAll();
    }
  });

  it('destroys the underlying request when the signal is aborted', async () => {
    let destroyed = false;
    const controller = new AbortController();

    mock.method(http, 'request', ((..._args: any[]) => {
      const request = new EventEmitter() as EventEmitter & {
        setTimeout: (ms: number, callback: () => void) => void;
        end: () => void;
        destroy: (error?: Error) => void;
      };

      request.setTimeout = () => {};
      request.end = () => {};
      request.destroy = error => {
        destroyed = true;
        if (error) queueMicrotask(() => request.emit('error', error));
      };

      return request;
    }) as never);

    try {
      const pending = safeNodeHttpTransport(
        {
          url: new URL('http://example.com/'),
          address: '93.184.216.34',
          family: 4,
        },
        'GET',
        1000,
        1024,
        controller.signal,
      );

      controller.abort(new SafeHttpError('REQUEST_TIMEOUT', 'Test abort'));

      await assert.rejects(pending, { code: 'REQUEST_TIMEOUT' });
      assert.equal(destroyed, true);
    } finally {
      mock.restoreAll();
    }
  });
});


describe('Safe HTTP Client', () => {
  it('cancels pending DNS validation without waiting for the request timeout', async () => {
    const controller = new AbortController();
    let markLookupStarted: (() => void) | undefined;
    const lookupStarted = new Promise<void>(resolve => {
      markLookupStarted = resolve;
    });
    const client = createSafeHttpClient(async () => response(), async () => {
      markLookupStarted?.();
      return new Promise<Array<{ address: string; family: number }>>(() => undefined);
    });

    const pending = client('https://example.com/', scope, {
      timeoutMs: 5_000,
      signal: controller.signal,
    });
    await lookupStarted;
    controller.abort(new Error('cancelled during DNS'));

    await assert.rejects(pending, /cancelled during DNS/);
  });

  it('propagates caller cancellation into an in-flight HTTP transport', async () => {
    const controller = new AbortController();
    let markStarted: (() => void) | undefined;
    const started = new Promise<void>(resolve => {
      markStarted = resolve;
    });
    const client = createSafeHttpClient((_target, _method, _timeout, _maxBytes, signal) =>
      new Promise((_resolve, reject) => {
        markStarted?.();
        signal.addEventListener('abort', () => reject(signal.reason), { once: true });
      }), resolver);

    const pending = client('https://example.com/', scope, {
      signal: controller.signal,
    });
    await started;
    controller.abort(new Error('test cancellation'));
    await assert.rejects(pending, /test cancellation/);
  });

  it('spaces concurrent requests to respect a configured minimum interval', async () => {
    const starts: number[] = [];
    const client = createSafeHttpClient(async () => {
      starts.push(Date.now());
      return response();
    }, resolver);
    await Promise.all([
      client('https://example.com/one', scope, { minRequestIntervalMs: 30 }),
      client('https://example.com/two', scope, { minRequestIntervalMs: 30 }),
    ]);
    assert.equal(starts.length, 2);
    assert.ok((starts[1] ?? 0) - (starts[0] ?? 0) >= 25);
  });

  it('forwards auth headers only to the original HTTPS origin', async () => {
    const observed: Array<{ url: string; headers: Readonly<Record<string, string>> | undefined }> = [];
    const transport: SafeHttpTransport = async (target, _method, _timeout, _maxBytes, _signal, headers) => {
      observed.push({ url: target.url.toString(), headers });
      if (observed.length === 1) {
        return {
          ...response(302, '', { location: 'https://other.example.com/next' }),
          url: target.url.toString(),
        };
      }
      return { ...response(200, 'OK'), url: target.url.toString() };
    };
    const client = createSafeHttpClient(transport, resolver);
    const multiHostScope: BlackboxScope = {
      ...scope,
      allowedHosts: ['example.com', 'other.example.com'],
    };

    await client('https://example.com/', multiHostScope, {
      headers: {
        Authorization: 'Bearer test-token',
        'User-Agent': 'HackerOne/researcher-handle',
        'X-HackerOne': 'researcher-handle',
      },
    });

    assert.equal(observed[0]?.headers?.authorization, 'Bearer test-token');
    assert.equal(observed[0]?.headers?.['user-agent'], 'HackerOne/researcher-handle');
    assert.equal(observed[0]?.headers?.['x-hackerone'], 'researcher-handle');
    assert.deepEqual(observed[1]?.headers, {});
  });

  it('rejects authentication headers on HTTP targets before transport', async () => {
    let called = false;
    const transport: SafeHttpTransport = async () => {
      called = true;
      return response();
    };
    const client = createSafeHttpClient(transport, resolver);

    await assert.rejects(
      client('http://example.com/', scope, {
        headers: { authorization: 'Bearer test-token' },
      }),
      { code: 'AUTH_HEADERS_REQUIRE_HTTPS' },
    );
    assert.equal(called, false);
  });

  it('rejects unsupported or malformed authentication headers', async () => {
    const client = createSafeHttpClient(async () => response(), resolver);

    await assert.rejects(
      client('https://example.com/', scope, {
        headers: { 'x-custom-header': 'value' },
      }),
      { code: 'INVALID_AUTH_HEADERS' },
    );
    await assert.rejects(
      client('https://example.com/', scope, {
        headers: { cookie: 'session=one\r\nX-Evil: yes' },
      }),
      { code: 'INVALID_AUTH_HEADERS' },
    );
  });

  it('blocks state-changing starting URLs with and without authentication', async () => {
    const unfilteredScope = { ...scope, excludedPaths: [] };
    let called = false;
    const client = createSafeHttpClient(async () => {
      called = true;
      return response();
    }, resolver);

    let deeplyEncodedPath = '/logout';
    for (let depth = 0; depth < 5; depth++) {
      deeplyEncodedPath = encodeURIComponent(deeplyEncodedPath);
    }
    let deeplyEncodedAction = 'delete';
    for (let depth = 0; depth < 4; depth++) {
      deeplyEncodedAction = encodeURIComponent(deeplyEncodedAction);
    }
    for (const url of [
      'https://example.com/logout',
      'https://example.com/logout.php',
      'https://example.com/delete-account',
      'https://example.com/payment-history',
      'https://example.com/%256cogout',
      'https://example.com/foo%2F..%2Flogout',
      'https://example.com/?action=%256c%6fgout',
      `https://example.com/${deeplyEncodedPath}`,
      `https://example.com/?action=${deeplyEncodedAction}`,
    ]) {
      await assert.rejects(
        client(url, unfilteredScope, {
          headers: { authorization: 'Bearer test-token' },
        }),
        error => {
          if (typeof error !== 'object' || error === null || !('code' in error)) return false;
          return error.code === 'STATE_CHANGING_URL_BLOCKED' || error.code === 'SCOPE_REJECTED';
        },
      );
    }
    assert.equal(called, false);
  });

  it('returns redirect metadata without contacting the redirect destination when configured', async () => {
    let calls = 0;
    const client = createSafeHttpClient(async target => {
      calls++;
      return {
        ...response(302, '', { location: 'https://redirect.example.invalid/path' }),
        url: target.url.toString(),
      };
    }, resolver);
    const result = await client('https://example.com/', scope, {
      followRedirects: false,
      maxRedirects: 0,
    });
    assert.equal(result.statusCode, 302);
    assert.equal(result.headers.location, 'https://redirect.example.invalid/path');
    assert.equal(calls, 1);
  });

  it('blocks unauthenticated requests and redirects to state-changing URLs', async () => {
    const unfilteredScope = { ...scope, excludedPaths: [] };
    let calls = 0;
    const client = createSafeHttpClient(async target => {
      calls++;
      return {
        ...response(302, '', { location: '/logout' }),
        url: target.url.toString(),
      };
    }, resolver);

    await assert.rejects(
      client('https://example.com/', unfilteredScope),
      { code: 'STATE_CHANGING_URL_BLOCKED' },
    );
    assert.equal(calls, 1);
  });

  it('blocks redirects to state-changing URLs during authenticated requests', async () => {
    const unfilteredScope = { ...scope, excludedPaths: [] };
    let calls = 0;
    const client = createSafeHttpClient(async target => {
      calls++;
      return {
        ...response(302, '', { location: '/logout' }),
        url: target.url.toString(),
      };
    }, resolver);

    await assert.rejects(
      client('https://example.com/', unfilteredScope, {
        headers: { cookie: 'session=test' },
      }),
      { code: 'STATE_CHANGING_URL_BLOCKED' },
    );
    assert.equal(calls, 1);
  });

  it('replays only unexpired cookies matching the HTTPS origin and request path', async () => {
    const captured: Array<{ url: string; cookie: string | undefined }> = [];
    const redirectingClient = createSafeHttpClient(async (target, _method, _timeout, _maxBytes, _signal, headers) => {
      captured.push({ url: target.url.toString(), cookie: headers?.cookie });
      if (captured.length === 1) {
        return { ...response(302, '', { location: '/accounting' }), url: target.url.toString() };
      }
      return { ...response(200, 'OK'), url: target.url.toString() };
    }, resolver);

    await redirectingClient('https://example.com/account/start', scope, {
      cookies: [
        { name: 'path', value: 'account', domain: 'example.com', path: '/account', expires: -1, secure: true },
        { name: 'domain', value: 'wide', domain: '.example.com', path: '/', expires: -1, secure: true },
        { name: 'expired', value: 'old', domain: 'example.com', path: '/', expires: 1, secure: true },
      ],
    });

    assert.equal(captured[0]?.cookie, 'path=account; domain=wide');
    assert.equal(captured[1]?.cookie, 'domain=wide');
  });

  it('rejects cookie replay over HTTP and blocks state-changing authenticated URLs', async () => {
    const unfilteredScope = { ...scope, excludedPaths: [] };
    let calls = 0;
    const client = createSafeHttpClient(async () => {
      calls++;
      return response();
    }, resolver);
    const cookies = [{
      name: 'session',
      value: 'test-session',
      domain: 'example.com',
      path: '/',
      expires: -1,
      secure: true,
    }];

    await assert.rejects(
      client('http://example.com/', scope, { cookies }),
      { code: 'AUTH_HEADERS_REQUIRE_HTTPS' },
    );
    await assert.rejects(
      client('https://example.com/logout', unfilteredScope, { cookies }),
      { code: 'STATE_CHANGING_URL_BLOCKED' },
    );
    assert.equal(calls, 0);
  });

  it('does not forward Playwright cookies to a different origin after redirect', async () => {
    const observed: Array<{ url: string; cookie: string | undefined }> = [];
    const multiHostScope: BlackboxScope = {
      ...scope,
      allowedHosts: ['example.com', 'other.example.com'],
    };
    const client = createSafeHttpClient(async (target, _method, _timeout, _maxBytes, _signal, headers) => {
      observed.push({ url: target.url.toString(), cookie: headers?.cookie });
      if (observed.length === 1) {
        return { ...response(302, '', { location: 'https://other.example.com/next' }), url: target.url.toString() };
      }
      return { ...response(200, 'OK'), url: target.url.toString() };
    }, resolver);

    await client('https://example.com/', multiHostScope, {
      cookies: [{
        name: 'session',
        value: 'test-session',
        domain: '.example.com',
        path: '/',
        expires: -1,
        secure: true,
      }],
    });

    assert.equal(observed[0]?.cookie, 'session=test-session');
    assert.equal(observed[1]?.cookie, undefined);
  });

  it('rejects malformed and oversized Playwright cookie headers', async () => {
    const client = createSafeHttpClient(async () => response(), resolver);

    await assert.rejects(
      client('https://example.com/', scope, {
        cookies: [{
          name: 'bad;name',
          value: 'value',
          domain: 'example.com',
          path: '/',
          expires: -1,
          secure: true,
        }],
      }),
      { code: 'INVALID_AUTH_HEADERS' },
    );

    for (const invalidValue of ['value,with,comma', 'value"with-quote', 'value\\with-backslash', 'unicode-☃']) {
      await assert.rejects(
        client('https://example.com/', scope, {
          cookies: [{
            name: 'session',
            value: invalidValue,
            domain: 'example.com',
            path: '/',
            expires: -1,
            secure: true,
          }],
        }),
        { code: 'INVALID_AUTH_HEADERS' },
      );
    }

    const largeCookies = Array.from({ length: 3 }, (_, index) => ({
      name: `session${index}`,
      value: 'x'.repeat(4096),
      domain: 'example.com',
      path: '/',
      expires: -1,
      secure: true,
    }));
    await assert.rejects(
      client('https://example.com/', scope, { cookies: largeCookies }),
      { code: 'INVALID_AUTH_HEADERS' },
    );
  });

  it('rejects unsupported HTTP methods', async () => {
    const client = createSafeHttpClient(
      async () => response(),
      resolver,
    );

    await assert.rejects(
      client('https://example.com/', scope, {
        method: 'POST' as never,
      }),
      (error: Error) =>
        error instanceof SafeHttpError &&
        error.code === 'UNSUPPORTED_METHOD',
    );
  });

  it('rejects invalid limits', async () => {
    const client = createSafeHttpClient(
      async () => response(),
      resolver,
    );

    await assert.rejects(
      client('https://example.com/', scope, { timeoutMs: 0 }),
      { code: 'REQUEST_FAILED' },
    );
    await assert.rejects(
      client('https://example.com/', scope, { timeoutMs: 120_001 }),
      { code: 'REQUEST_FAILED' },
    );
    await assert.rejects(
      client('https://example.com/', scope, { maxResponseBytes: 10_000_001 }),
      { code: 'REQUEST_FAILED' },
    );
  });

  it('rejects targets outside scope before transport', async () => {
    let called = false;

    const transport: SafeHttpTransport = async () => {
      called = true;
      return response();
    };

    const client = createSafeHttpClient(transport, resolver);

    await assert.rejects(
      client('https://evil.example/', scope),
      { code: 'SCOPE_REJECTED' },
    );

    assert.equal(called, false);
  });

  it('passes the validated IP to the transport', async () => {
    let pinnedAddress = '';

    const transport: SafeHttpTransport = async target => {
      pinnedAddress = target.address;
      return response();
    };

    const client = createSafeHttpClient(transport, resolver);
    const result = await client('https://example.com/', scope);

    assert.equal(pinnedAddress, '93.184.216.34');
    assert.equal(result.statusCode, 200);
    assert.equal(result.body.toString(), 'OK');
    assert.equal(result.redirects, 0);
  });

  it('revalidates redirect destinations before another request', async () => {
    let calls = 0;

    const transport: SafeHttpTransport = async () => {
      calls++;
      return response(302, '', {
        location: 'https://evil.example/next',
      });
    };

    const client = createSafeHttpClient(transport, resolver);

    await assert.rejects(
      client('https://example.com/', scope),
      { code: 'SCOPE_REJECTED' },
    );

    assert.equal(calls, 1);
  });

  it('allows an in-scope redirect after revalidation', async () => {
    let calls = 0;

    const transport: SafeHttpTransport = async target => {
      calls++;

      if (calls === 1) {
        return {
          ...response(302, '', { location: '/next' }),
          url: target.url.toString(),
        };
      }

      return {
        ...response(200, 'Finished'),
        url: target.url.toString(),
      };
    };

    const client = createSafeHttpClient(transport, resolver);
    const result = await client('https://example.com/', scope);

    assert.equal(calls, 2);
    assert.equal(result.redirects, 1);
    assert.equal(result.body.toString(), 'Finished');
  });

  it('rejects oversized responses', async () => {
    const transport: SafeHttpTransport = async () =>
      response(200, '123456789');

    const client = createSafeHttpClient(transport, resolver);

    await assert.rejects(
      client('https://example.com/', scope, {
        maxResponseBytes: 4,
      }),
      { code: 'RESPONSE_TOO_LARGE' },
    );
  });

  it('aborts the transport when the total request deadline expires', async () => {
    let receivedSignal: AbortSignal | undefined;

    const transport: SafeHttpTransport = async (
      _target,
      _method,
      _timeout,
      _maxBytes,
      signal,
    ) => {
      receivedSignal = signal;

      return new Promise((_resolve, reject) => {
        signal.addEventListener(
          'abort',
          () => reject(signal.reason),
          { once: true },
        );
      });
    };

    const client = createSafeHttpClient(transport, resolver);

    await assert.rejects(
      client('https://example.com/', scope, { timeoutMs: 25 }),
      (error: Error) =>
        error instanceof SafeHttpError &&
        error.code === 'REQUEST_TIMEOUT',
    );

    assert.ok(receivedSignal);
    assert.equal(receivedSignal.aborted, true);
  });

  it('propagates transport timeout errors', async () => {
    const transport: SafeHttpTransport = async () => {
      throw new SafeHttpError(
        'REQUEST_TIMEOUT',
        'Simulated timeout',
      );
    };

    const client = createSafeHttpClient(transport, resolver);

    await assert.rejects(
      client('https://example.com/', scope),
      { code: 'REQUEST_TIMEOUT' },
    );
  });

  it('rejects redirects containing credentials', async () => {
    const transport: SafeHttpTransport = async () =>
      response(302, '', {
        location: 'https://user:pass@example.com/next',
      });

    const client = createSafeHttpClient(transport, resolver);

    await assert.rejects(
      client('https://example.com/', scope),
      { code: 'INVALID_REDIRECT' },
    );
  });

  it('applies the total deadline to DNS validation and never sends after DNS times out', async () => {
    let transportCalled = false;
    const slowResolver = async () => new Promise<Array<{address: string; family: number}>>(() => {});
    const transport: SafeHttpTransport = async () => {
      transportCalled = true;
      return response();
    };

    const client = createSafeHttpClient(transport, slowResolver);

    await assert.rejects(
      client('https://example.com/', scope, { timeoutMs: 25 }),
      { code: 'REQUEST_TIMEOUT' },
    );

    assert.equal(transportCalled, false);
  });

  it('shares one time budget across redirects instead of resetting the timeout', async () => {
    const budgets: number[] = [];
    let calls = 0;
    const transport: SafeHttpTransport = async (target, _method, timeout) => {
      budgets.push(timeout);
      calls++;

      if (calls === 1) {
        await new Promise(resolve => setTimeout(resolve, 30));
        return {
          ...response(302, '', { location: '/next' }),
          url: target.url.toString(),
        };
      }

      return {
        ...response(200, 'Done'),
        url: target.url.toString(),
      };
    };

    const client = createSafeHttpClient(transport, resolver);
    const result = await client('https://example.com/', scope, {
      timeoutMs: 500,
    });

    assert.equal(result.statusCode, 200);
    assert.equal(calls, 2);
    assert.equal(budgets.length, 2);
    assert.ok(budgets[1]! < budgets[0]! - 10);
  });
});
