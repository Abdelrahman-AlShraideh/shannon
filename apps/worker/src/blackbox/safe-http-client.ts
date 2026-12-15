import http, { type IncomingHttpHeaders, type ClientRequest } from 'node:http';
import https from 'node:https';
import { isIP } from 'node:net';

import type { BlackboxScope } from './scope.js';
import { validateTarget } from './target-validator.js';

export type SafeHttpMethod = 'GET' | 'HEAD' | 'OPTIONS';

export interface SafeHttpCookie {
  readonly name: string;
  readonly value: string;
  readonly domain: string;
  readonly path: string;
  /** Unix seconds; -1 denotes a session cookie. */
  readonly expires: number;
  readonly secure: boolean;
}

export interface SafeHttpOptions {
  method?: SafeHttpMethod;
  timeoutMs?: number;
  /** Minimum gap between network requests made by this client instance. */
  minRequestIntervalMs?: number;
  maxResponseBytes?: number;
  maxRedirects?: number;
  /** Return redirect metadata without following the Location. */
  followRedirects?: boolean;
  headers?: Readonly<Record<string, string>>;
  cookies?: readonly SafeHttpCookie[];
  signal?: AbortSignal;
}

export interface SafeHttpResponse {
  url: string;
  statusCode: number;
  headers: IncomingHttpHeaders;
  body: Buffer;
  redirects: number;
}

export type SafeHttpErrorCode =
  | 'SCOPE_REJECTED'
  | 'NETWORK_REJECTED'
  | 'UNSUPPORTED_METHOD'
  | 'REDIRECT_LIMIT'
  | 'INVALID_REDIRECT'
  | 'RESPONSE_TOO_LARGE'
  | 'UNSUPPORTED_CONTENT_ENCODING'
  | 'REQUEST_TIMEOUT'
  | 'REQUEST_FAILED'
  | 'INVALID_AUTH_HEADERS'
  | 'AUTH_HEADERS_REQUIRE_HTTPS'
  | 'STATE_CHANGING_URL_BLOCKED';

export class SafeHttpError extends Error {
  constructor(
    public readonly code: SafeHttpErrorCode,
    message: string,
  ) {
    super(message);
    this.name = 'SafeHttpError';
  }
}

export interface SafeHttpTarget {
  url: URL;
  address: string;
  family: number;
}

export interface SafeHttpTransportResponse {
  url: string;
  statusCode: number;
  headers: IncomingHttpHeaders;
  body: Buffer;
}

export type SafeHttpTransport = (
  target: SafeHttpTarget,
  method: SafeHttpMethod,
  timeoutMs: number,
  maxResponseBytes: number,
  signal: AbortSignal,
  headers?: Readonly<Record<string, string>>,
) => Promise<SafeHttpTransportResponse>;

export type SafeResolver = (
  hostname: string,
) => Promise<Array<{ address: string; family: number }>>;

const MAX_TIMEOUT_MS = 120_000;
const MAX_RESPONSE_BYTES = 10_000_000;
const MAX_REDIRECTS = 10;
const ALLOWED_AUTH_HEADERS = new Set([
  'authorization', 'cookie', 'x-api-key', 'x-auth-token', 'x-csrf-token', 'x-xsrf-token',
  // Required by some coordinated disclosure programs to identify authorized research traffic.
  'user-agent', 'x-hackerone', 'origin',
]);

const requestOnce: SafeHttpTransport = (
  target,
  method,
  timeoutMs,
  maxResponseBytes,
  signal,
  authHeaders = {},
) => new Promise((resolve, reject) => {
  const isHttps = target.url.protocol === 'https:';

  const headers = {
    'user-agent': 'Shannon-Blackbox-MVP/0.1',
    accept: '*/*',
    'accept-encoding': 'identity',
    connection: 'close',
    ...authHeaders,
  };

  let settled = false;
  let removeAbortListener = () => {};

  const fail = (error: Error) => {
    if (settled) return;
    settled = true;
    removeAbortListener();
    reject(error);
  };

  const onResponse = (response: import('node:http').IncomingMessage) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;

    const encoding = response.headers['content-encoding'];

    if (encoding && encoding.toLowerCase() !== 'identity') {
      response.destroy();
      fail(new SafeHttpError(
        'UNSUPPORTED_CONTENT_ENCODING',
        'Compressed responses are not supported.',
      ));
      return;
    }

    response.on('data', (chunk: Buffer | string) => {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buffer.length;

      if (totalBytes > maxResponseBytes) {
        response.destroy();
        fail(new SafeHttpError(
          'RESPONSE_TOO_LARGE',
          'Response exceeded the configured size limit.',
        ));
        return;
      }

      chunks.push(buffer);
    });

    response.on('end', () => {
      if (settled) return;
      settled = true;

      removeAbortListener();

      resolve({
        url: target.url.toString(),
        statusCode: response.statusCode ?? 0,
        headers: response.headers,
        body: Buffer.concat(chunks),
      });
    });

    response.on('error', error => fail(error));
  };

  const pinnedLookup = (
    _hostname: string,
    options: number | {
      family?: number | 'IPv4' | 'IPv6' | undefined;
      hints?: number | undefined;
      all?: boolean | undefined;
      verbatim?: boolean | undefined;
    },
    callback: (
      error: NodeJS.ErrnoException | null,
      address: string | Array<{ address: string; family: number }>,
      family?: number,
    ) => void,
  ): void => {
    if (typeof options === 'object' && options.all) {
      callback(null, [{
        address: target.address,
        family: target.family,
      }]);
      return;
    }

    callback(null, target.address, target.family);
  };

  const requestOptions = {
    method,
    headers,
    lookup: pinnedLookup,
    timeout: timeoutMs,
  };

  let request: ClientRequest;

  try {
    request = isHttps
      ? https.request(target.url, {
          ...requestOptions,
          servername: target.url.hostname,
          rejectUnauthorized: true,
        }, onResponse)
      : http.request(target.url, requestOptions, onResponse);
  } catch (error) {
    fail(error instanceof Error ? error : new Error(String(error)));
    return;
  }

  request.on('error', error => fail(error));

  const onAbort = () => {
    const reason = signal.reason;
    request.destroy(
      reason instanceof Error
        ? reason
        : new SafeHttpError('REQUEST_TIMEOUT', 'HTTP request was aborted.'),
    );
  };

  signal.addEventListener('abort', onAbort, { once: true });
  removeAbortListener = () => signal.removeEventListener('abort', onAbort);

  if (signal.aborted) {
    onAbort();
    return;
  }

  request.setTimeout(timeoutMs, () => {
    request.destroy(new SafeHttpError(
      'REQUEST_TIMEOUT',
      'HTTP request timed out due to inactivity.',
    ));
  });

  request.end();
});

export const safeNodeHttpTransport = requestOnce;

export function isPotentiallyStateChangingUrl(rawUrl: string | URL): boolean {
  let url: URL;
  try {
    url = rawUrl instanceof URL ? rawUrl : new URL(rawUrl);
  } catch {
    return true;
  }
  const riskySegment = /(?:^|[\/;])(?:logout|logoff|signout|sign-out|delete|remove|revoke|unsubscribe|deactivate|destroy|checkout|purchase|transfer|payment|pay)(?:[\/;._-]|$)/iu;
  let pathname = url.pathname;
  let pathDecodingComplete = false;
  for (let depth = 0; depth < 4; depth++) {
    const normalized = pathname.replace(/\\/gu, '/').replace(/\/{2,}/gu, '/');
    if (riskySegment.test(normalized)) return true;
    let decoded: string;
    try {
      decoded = decodeURIComponent(pathname);
    } catch {
      return true;
    }
    if (decoded === pathname) {
      pathDecodingComplete = true;
      break;
    }
    pathname = decoded;
  }
  if (!pathDecodingComplete) return true;

  for (const [key, rawValue] of url.searchParams) {
    if (!/^(?:action|operation|intent)$/iu.test(key)) continue;
    let value = rawValue;
    let valueDecodingComplete = false;
    for (let depth = 0; depth < 3; depth++) {
      if (/(?:logout|logoff|signout|delete|remove|revoke|unsubscribe|deactivate|destroy|purchase|transfer|payment|pay)/iu.test(value)) return true;
      try {
        const decoded = decodeURIComponent(value);
        if (decoded === value) {
          valueDecodingComplete = true;
          break;
        }
        value = decoded;
      } catch {
        return true;
      }
    }
    if (!valueDecodingComplete) return true;
  }
  return false;
}
function normalizeAuthHeaders(headers: Readonly<Record<string, string>> | undefined): Record<string, string> {
  if (headers === undefined) return {};
  if (headers === null || typeof headers !== 'object' || Array.isArray(headers)) {
    throw new SafeHttpError('INVALID_AUTH_HEADERS', 'Authentication headers must be a plain object.');
  }
  const entries = Object.entries(headers);
  if (entries.length > 6) throw new SafeHttpError('INVALID_AUTH_HEADERS', 'Too many authentication headers were supplied.');
  const normalized: Record<string, string> = {};
  let totalLength = 0;
  for (const [rawName, value] of entries) {
    const name = rawName.toLowerCase();
    if (!ALLOWED_AUTH_HEADERS.has(name) || typeof value !== 'string' || value.length === 0) {
      throw new SafeHttpError('INVALID_AUTH_HEADERS', `Authentication header is not allowed: ${rawName}`);
    }
    if (value.length > 4096 || /[\r\n\x00-\x1f\x7f]/u.test(value)) {
      throw new SafeHttpError('INVALID_AUTH_HEADERS', `Authentication header value is invalid: ${rawName}`);
    }
    totalLength += name.length + value.length;
    if (totalLength > 8192) throw new SafeHttpError('INVALID_AUTH_HEADERS', 'Authentication headers exceed the 8 KB limit.');
    if (normalized[name] !== undefined) throw new SafeHttpError('INVALID_AUTH_HEADERS', `Duplicate authentication header: ${name}`);
    normalized[name] = value;
  }
  return normalized;
}
function normalizeCookies(cookies: readonly SafeHttpCookie[] | undefined): SafeHttpCookie[] {
  if (cookies === undefined) return [];
  if (!Array.isArray(cookies) || cookies.length > 1000) {
    throw new SafeHttpError('INVALID_AUTH_HEADERS', 'Playwright cookie state must contain at most 1000 cookies.');
  }
  return cookies.map(cookie => {
    if (
      !cookie || typeof cookie !== 'object' ||
      typeof cookie.name !== 'string' || !/^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}$/u.test(cookie.name) ||
      typeof cookie.value !== 'string' || cookie.value.length > 4096 ||
      !/^[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]*$/u.test(cookie.value) ||
      typeof cookie.domain !== 'string' || cookie.domain.length > 253 ||
      !/^\.?[a-z0-9.-]+$/iu.test(cookie.domain) ||
      cookie.domain.includes('..') ||
      typeof cookie.path !== 'string' || cookie.path.length > 4096 || !cookie.path.startsWith('/') ||
      /[\r\n\x00-\x1f\x7f;]/u.test(cookie.path) ||
      typeof cookie.expires !== 'number' || !Number.isFinite(cookie.expires) ||
      (cookie.expires !== -1 && cookie.expires < 0) ||
      typeof cookie.secure !== 'boolean'
    ) {
      throw new SafeHttpError('INVALID_AUTH_HEADERS', 'Playwright cookie state contains an invalid cookie.');
    }
    return {
      name: cookie.name,
      value: cookie.value,
      domain: cookie.domain.toLowerCase(),
      path: cookie.path,
      expires: cookie.expires,
      secure: cookie.secure,
    };
  });
}

function cookieHeaderForUrl(cookies: readonly SafeHttpCookie[], url: URL): string | undefined {
  const now = Date.now() / 1000;
  const matching = cookies.filter(cookie => {
    const domain = cookie.domain.startsWith('.') ? cookie.domain.slice(1) : cookie.domain;
    const domainMatches = cookie.domain.startsWith('.')
      ? url.hostname === domain || url.hostname.endsWith(`.${domain}`)
      : url.hostname === domain;
    const pathMatches = url.pathname === cookie.path ||
      url.pathname.startsWith(cookie.path.endsWith('/') ? cookie.path : `${cookie.path}/`);
    return domainMatches && pathMatches &&
      (cookie.expires === -1 || cookie.expires > now) &&
      (!cookie.secure || url.protocol === 'https:');
  }).sort((a, b) => b.path.length - a.path.length);

  if (matching.length === 0) return undefined;
  const header = matching.map(cookie => `${cookie.name}=${cookie.value}`).join('; ');
  if (header.length > 8192) {
    throw new SafeHttpError('INVALID_AUTH_HEADERS', 'Matching Playwright cookies exceed the 8 KB request-header limit.');
  }
  return header;
}

export function createSafeHttpClient(
  transport: SafeHttpTransport = requestOnce,
  resolver?: SafeResolver,
) {
  let nextRequestAt = 0;
  let scheduling: Promise<void> = Promise.resolve();
  const reserveRequestSlot = (intervalMs: number, signal: AbortSignal): Promise<void> => {
    const scheduled = scheduling.then(async () => {
      if (signal.aborted) throw signal.reason instanceof Error ? signal.reason : new Error('HTTP request cancelled.');
      const waitMs = Math.max(0, nextRequestAt - Date.now());
      if (waitMs > 0) {
        await new Promise<void>((resolve, reject) => {
          const timer = setTimeout(() => { signal.removeEventListener('abort', onAbort); resolve(); }, waitMs);
          const onAbort = () => { clearTimeout(timer); reject(signal.reason instanceof Error ? signal.reason : new Error('HTTP request cancelled.')); };
          signal.addEventListener('abort', onAbort, { once: true });
          if (signal.aborted) onAbort();
        });
      }
      if (signal.aborted) throw signal.reason instanceof Error ? signal.reason : new Error('HTTP request cancelled.');
      nextRequestAt = Date.now() + intervalMs;
    });
    scheduling = scheduled.then(() => undefined, () => undefined);
    return scheduled;
  };

  return async function safeRequest(
    rawUrl: string,
    scope: BlackboxScope,
    options: SafeHttpOptions = {},
  ): Promise<SafeHttpResponse> {
    const method = options.method ?? 'GET';
    const timeoutMs = options.timeoutMs ?? 10_000;
    const maxResponseBytes = options.maxResponseBytes ?? 1_000_000;
    const maxRedirects = options.maxRedirects ?? 3;
    const followRedirects = options.followRedirects ?? true;
    const minRequestIntervalMs = options.minRequestIntervalMs ?? 0;

    if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
      throw new SafeHttpError(
        'UNSUPPORTED_METHOD',
        `HTTP method ${method} is not allowed.`,
      );
    }

    if (
      !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > MAX_TIMEOUT_MS ||
      !Number.isSafeInteger(maxResponseBytes) || maxResponseBytes < 1 || maxResponseBytes > MAX_RESPONSE_BYTES ||
      !Number.isSafeInteger(maxRedirects) ||
      maxRedirects < 0 || maxRedirects > MAX_REDIRECTS ||
      typeof followRedirects !== 'boolean' ||
      !Number.isSafeInteger(minRequestIntervalMs) || minRequestIntervalMs < 0 || minRequestIntervalMs > 60_000
    ) {
      throw new SafeHttpError(
        'REQUEST_FAILED',
        'Invalid HTTP client limits.',
      );
    }

    const authHeaders = normalizeAuthHeaders(options.headers);
    const cookies = normalizeCookies(options.cookies);
    if (cookies.length > 0 && authHeaders.cookie !== undefined) {
      throw new SafeHttpError('INVALID_AUTH_HEADERS', 'Use either a Playwright storage-state file or a Cookie header, not both.');
    }
    const hasCredentials = Object.keys(authHeaders).length > 0 || cookies.length > 0;
    let currentUrl = rawUrl;
    let initialOrigin: string | undefined;
    let redirects = 0;
    const controller = new AbortController();
    const externalAbort = (): void => {
      const reason = options.signal?.reason;
      controller.abort(
        reason instanceof Error
          ? reason
          : new SafeHttpError('REQUEST_FAILED', 'HTTP operation was cancelled.'),
      );
    };
    if (options.signal?.aborted) {
      externalAbort();
    } else {
      options.signal?.addEventListener('abort', externalAbort, { once: true });
    }
    const deadlineAt = Date.now() + timeoutMs;
    let timeoutTimer: NodeJS.Timeout | undefined;
    let rejectAbort: (reason: Error) => void = () => undefined;
    const abortPromise = new Promise<never>((_resolve, reject) => {
      rejectAbort = reject;
    });
    const onControllerAbort = (): void => {
      const reason = controller.signal.reason;
      rejectAbort(
        reason instanceof Error
          ? reason
          : new SafeHttpError('REQUEST_FAILED', 'HTTP operation was cancelled.'),
      );
    };
    controller.signal.addEventListener('abort', onControllerAbort, { once: true });
    if (controller.signal.aborted) onControllerAbort();

    const timeoutPromise = new Promise<never>((_resolve, reject) => {
      timeoutTimer = setTimeout(() => {
        const timeoutError = new SafeHttpError(
          'REQUEST_TIMEOUT',
          'HTTP operation exceeded its total time limit.',
        );
        controller.abort(timeoutError);
        reject(timeoutError);
      }, timeoutMs);
    });

    const remainingTime = (): number => {
      if (controller.signal.aborted) {
        throw controller.signal.reason instanceof Error
          ? controller.signal.reason
          : new SafeHttpError('REQUEST_TIMEOUT', 'HTTP operation timed out.');
      }

      const remaining = deadlineAt - Date.now();
      if (remaining <= 0) {
        const timeoutError = new SafeHttpError(
          'REQUEST_TIMEOUT',
          'HTTP operation exceeded its total time limit.',
        );
        controller.abort(timeoutError);
        throw timeoutError;
      }

      return remaining;
    };

    const operation = async (): Promise<SafeHttpResponse> => {
      while (true) {
        remainingTime();

        const validation = await Promise.race([
          validateTarget(currentUrl, scope, resolver),
          timeoutPromise,
          abortPromise,
        ]);

        // DNS resolution may finish after the deadline. Never allow a late
        // validation result to start a network request.
        const requestBudgetMs = remainingTime();

        if (!validation.allowed) {
          throw new SafeHttpError(
            validation.stage === 'scope'
              ? 'SCOPE_REJECTED'
              : 'NETWORK_REJECTED',
            `Target rejected: ${validation.reason}`,
          );
        }

        const address = validation.addresses[0];
        const family = address ? isIP(address) : 0;

        if (!address || family === 0) {
          throw new SafeHttpError(
            'NETWORK_REJECTED',
            'No valid pinned IP address was available.',
          );
        }

        const target: SafeHttpTarget = {
          url: new URL(validation.url),
          address,
          family,
        };

        if (initialOrigin === undefined) {
          initialOrigin = target.url.origin;
          if (isPotentiallyStateChangingUrl(target.url)) {
            throw new SafeHttpError('STATE_CHANGING_URL_BLOCKED', 'Request to a potentially state-changing URL was blocked.');
          }
          if (hasCredentials && target.url.protocol !== 'https:') {
            throw new SafeHttpError('AUTH_HEADERS_REQUIRE_HTTPS', 'Authentication headers may only be sent to an HTTPS target.');
          }
        }
        const requestHeaders: Record<string, string> =
          target.url.protocol === 'https:' && target.url.origin === initialOrigin
            ? { ...authHeaders }
            : {};
        if (hasCredentials && target.url.origin === initialOrigin && target.url.protocol === 'https:') {
          const cookieHeader = cookieHeaderForUrl(cookies, target.url);
          if (cookieHeader !== undefined) requestHeaders.cookie = cookieHeader;
        }
        await Promise.race([reserveRequestSlot(minRequestIntervalMs, controller.signal), timeoutPromise, abortPromise]);
        const response = await Promise.race([
          transport(
            target,
            method,
            requestBudgetMs,
            maxResponseBytes,
            controller.signal,
            requestHeaders,
          ),
          timeoutPromise,
        ]);

        remainingTime();

        if (response.body.length > maxResponseBytes) {
          throw new SafeHttpError(
            'RESPONSE_TOO_LARGE',
            'Response exceeded the configured size limit.',
          );
        }

        const status = response.statusCode;
        const isRedirect = [301, 302, 303, 307, 308].includes(status);

        if (!isRedirect || !response.headers.location || !followRedirects) {
          return { ...response, redirects };
        }

        if (redirects >= maxRedirects) {
          throw new SafeHttpError(
            'REDIRECT_LIMIT',
            'Maximum redirect count exceeded.',
          );
        }

        let nextUrl: URL;

        try {
          nextUrl = new URL(response.headers.location, target.url);
        } catch {
          throw new SafeHttpError(
            'INVALID_REDIRECT',
            'Redirect location is invalid.',
          );
        }

        if (
          !['http:', 'https:'].includes(nextUrl.protocol) ||
          nextUrl.username ||
          nextUrl.password
        ) {
          throw new SafeHttpError(
            'INVALID_REDIRECT',
            'Redirect destination is not allowed.',
          );
        }

        if (isPotentiallyStateChangingUrl(nextUrl)) {
          throw new SafeHttpError('STATE_CHANGING_URL_BLOCKED', 'Redirect to a potentially state-changing URL was blocked.');
        }

        currentUrl = nextUrl.toString();
        redirects++;
      }
    };

    try {
      return await Promise.race([operation(), timeoutPromise, abortPromise]);
    } finally {
      if (timeoutTimer) clearTimeout(timeoutTimer);
      controller.signal.removeEventListener('abort', onControllerAbort);
      options.signal?.removeEventListener('abort', externalAbort);
    }
  };
}

export const safeHttpRequest = createSafeHttpClient();
