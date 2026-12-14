import http, { type IncomingHttpHeaders, type ClientRequest } from 'node:http';
import https from 'node:https';
import { isIP } from 'node:net';

import type { BlackboxScope } from './scope.js';
import { validateTarget } from './target-validator.js';

export type SafeHttpMethod = 'GET' | 'HEAD' | 'OPTIONS';

export interface SafeHttpOptions {
  method?: SafeHttpMethod;
  timeoutMs?: number;
  maxResponseBytes?: number;
  maxRedirects?: number;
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
  | 'REQUEST_FAILED';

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
) => Promise<SafeHttpTransportResponse>;

export type SafeResolver = (
  hostname: string,
) => Promise<Array<{ address: string; family: number }>>;

const MAX_TIMEOUT_MS = 120_000;
const MAX_RESPONSE_BYTES = 10_000_000;
const MAX_REDIRECTS = 10;

const requestOnce: SafeHttpTransport = (
  target,
  method,
  timeoutMs,
  maxResponseBytes,
  signal,
) => new Promise((resolve, reject) => {
  const isHttps = target.url.protocol === 'https:';

  const headers = {
    'user-agent': 'Shannon-Blackbox-MVP/0.1',
    accept: '*/*',
    'accept-encoding': 'identity',
    connection: 'close',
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

export function createSafeHttpClient(
  transport: SafeHttpTransport = requestOnce,
  resolver?: SafeResolver,
) {
  return async function safeRequest(
    rawUrl: string,
    scope: BlackboxScope,
    options: SafeHttpOptions = {},
  ): Promise<SafeHttpResponse> {
    const method = options.method ?? 'GET';
    const timeoutMs = options.timeoutMs ?? 10_000;
    const maxResponseBytes = options.maxResponseBytes ?? 1_000_000;
    const maxRedirects = options.maxRedirects ?? 3;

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
      maxRedirects < 0 || maxRedirects > MAX_REDIRECTS
    ) {
      throw new SafeHttpError(
        'REQUEST_FAILED',
        'Invalid HTTP client limits.',
      );
    }

    let currentUrl = rawUrl;
    let redirects = 0;
    const controller = new AbortController();
    const deadlineAt = Date.now() + timeoutMs;
    let timeoutTimer: NodeJS.Timeout | undefined;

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

        const response = await Promise.race([
          transport(
            target,
            method,
            requestBudgetMs,
            maxResponseBytes,
            controller.signal,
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

        if (!isRedirect || !response.headers.location) {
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

        currentUrl = nextUrl.toString();
        redirects++;
      }
    };

    try {
      return await Promise.race([operation(), timeoutPromise]);
    } finally {
      if (timeoutTimer) clearTimeout(timeoutTimer);
    }
  };
}

export const safeHttpRequest = createSafeHttpClient();
