
export interface BlackboxScope {
  readonly allowedHosts: readonly string[];
  readonly excludedHosts?: readonly string[];
  readonly allowedPorts: readonly number[];
  readonly excludedPorts?: readonly number[];
  readonly excludedPaths?: readonly string[];
  /** Optional in-scope path prefixes; when present, all other paths are rejected. */
  readonly allowedPaths?: readonly string[];
}

export type ScopeDecision =
  | {
      readonly allowed: true;
      readonly normalizedUrl: string;
      readonly host: string;
      readonly port: number;
    }
  | {
      readonly allowed: false;
      readonly code:
        | 'INVALID_POLICY'
        | 'INVALID_URL'
        | 'UNSUPPORTED_PROTOCOL'
        | 'CREDENTIALS_NOT_ALLOWED'
        | 'HOST_NOT_EXPLICITLY_ALLOWED'
        | 'HOST_EXCLUDED'
        | 'PORT_NOT_ALLOWED'
        | 'PORT_EXCLUDED'
        | 'PATH_EXCLUDED'
        | 'PATH_NOT_ALLOWED';
    };

const POLICY_KEYS = new Set([
  'allowedHosts',
  'excludedHosts',
  'allowedPorts',
  'excludedPorts',
  'excludedPaths',
  'allowedPaths',
]);

function normalizeHost(value: string): string | null {
  const host = value.trim().toLowerCase().replace(/\.$/u, '');

  if (!host || host.length > 253 || host.includes('*') || host.includes('/') || host.includes(':')) {
    return null;
  }

  try {
    const parsed = new URL(`https://${host}`);
    return parsed.hostname === host ? host : null;
  } catch {
    return null;
  }
}

function isStringArray(value: unknown): value is readonly string[] {
  return Array.isArray(value) &&
    value.every((item) => typeof item === 'string');
}

function isPortArray(value: unknown): value is readonly number[] {
  return Array.isArray(value) &&
    value.every((item) =>
      Number.isInteger(item) && item >= 1 && item <= 65535
    );
}

function validatePolicy(scope: BlackboxScope): boolean {
  if (!scope || typeof scope !== 'object' || Array.isArray(scope)) {
    return false;
  }

  if (Object.keys(scope).some((key) => !POLICY_KEYS.has(key))) {
    return false;
  }

  if (!isStringArray(scope.allowedHosts) ||
      scope.allowedHosts.length === 0 || scope.allowedHosts.length > 100) return false;

  if (!isPortArray(scope.allowedPorts) ||
      scope.allowedPorts.length === 0 || scope.allowedPorts.length > 100) return false;

  if (scope.excludedHosts !== undefined &&
      (!isStringArray(scope.excludedHosts) || scope.excludedHosts.length > 100)) return false;

  if (scope.excludedPorts !== undefined &&
      (!isPortArray(scope.excludedPorts) || scope.excludedPorts.length > 100)) return false;

  if (scope.excludedPaths !== undefined &&
      (!isStringArray(scope.excludedPaths) ||
        scope.excludedPaths.length > 1000 ||
        scope.excludedPaths.some(path => path.length > 4096))) return false;

  if (scope.allowedPaths !== undefined &&
      (!isStringArray(scope.allowedPaths) || scope.allowedPaths.length === 0 ||
        scope.allowedPaths.length > 1000 ||
        scope.allowedPaths.some(path => path.length > 4096))) return false;

  if (scope.allowedHosts.some((host) => normalizeHost(host) === null)) {
    return false;
  }

  if ((scope.excludedHosts ?? []).some(
    (host) => normalizeHost(host) === null
  )) return false;

  if ([...(scope.excludedPaths ?? []), ...(scope.allowedPaths ?? [])].some(
    (path) => !path.startsWith('/') || path.includes('\\')
  )) return false;

  return true;
}

function canonicalizePath(pathname: string): string {
  const normalizedSeparators = pathname.replace(/\\/gu, '/').replace(/\/{2,}/gu, '/');
  const trailingSlash = normalizedSeparators.endsWith('/');
  const segments: string[] = [];

  for (const segment of normalizedSeparators.split('/')) {
    if (!segment || segment === '.') continue;
    if (segment === '..') {
      segments.pop();
      continue;
    }
    segments.push(segment);
  }

  const result = `/${segments.join('/')}`;
  return trailingSlash && result !== '/' ? `${result}/` : result;
}

/**
 * Build path variants across a few decoding layers. Different reverse proxies
 * and application servers disagree about when percent-encoded separators and
 * dot segments are decoded. Exclusions must match every plausible form.
 */
function pathVariants(pathname: string): string[] | null {
  const variants = new Set<string>();
  let current = pathname;

  for (let depth = 0; depth < 4; depth++) {
    variants.add(canonicalizePath(current));

    let decoded: string;
    try {
      decoded = decodeURIComponent(current);
    } catch {
      return null;
    }

    if (decoded === current) return [...variants];
    current = decoded;
  }

  // Still encoded after the bounded decoding passes: fail closed.
  if (/%[0-9a-f]{2}/iu.test(current)) return null;
  variants.add(canonicalizePath(current));
  return [...variants];
}

function pathMatchesPrefix(pathname: string, prefix: string): boolean {
  const candidate = pathname.toLowerCase();
  const normalizedPrefix = canonicalizePath(prefix).replace(/\/+$/u, '').toLowerCase();
  return candidate === normalizedPrefix ||
    candidate.startsWith(normalizedPrefix === '/' ? '/' : `${normalizedPrefix}/`) ||
    candidate.startsWith(`${normalizedPrefix};`);
}

function pathIsExcluded(
  pathname: string,
  excludedPaths: readonly string[]
): boolean {
  const candidates = pathVariants(pathname);
  // Malformed or unusually deeply encoded paths are not safe to request.
  if (candidates === null) return true;

  return excludedPaths.some((prefix) => {
    const prefixCandidates = pathVariants(prefix);
    if (prefixCandidates === null) return true;
    return candidates.some(candidate =>
      prefixCandidates.some(normalizedPrefix =>
        pathMatchesPrefix(candidate, normalizedPrefix)
      )
    );
  });
}

function pathIsAllowed(pathname: string, allowedPaths: readonly string[] | undefined): boolean {
  if (allowedPaths === undefined) return true;
  const candidates = pathVariants(pathname);
  if (candidates === null) return false;
  return allowedPaths.some(prefix => {
    const prefixCandidates = pathVariants(prefix);
    if (prefixCandidates === null) return false;
    return candidates.some(candidate =>
      prefixCandidates.some(normalizedPrefix => pathMatchesPrefix(candidate, normalizedPrefix))
    );
  });
}

export function validateTargetUrl(
  rawUrl: string,
  scope: BlackboxScope
): ScopeDecision {
  if (typeof rawUrl !== 'string' || rawUrl.length === 0 || rawUrl.length > 8192) {
    return { allowed: false, code: 'INVALID_URL' };
  }

  if (!validatePolicy(scope)) {
    return { allowed: false, code: 'INVALID_POLICY' };
  }

  let url: URL;

  try {
    url = new URL(rawUrl);
  } catch {
    return { allowed: false, code: 'INVALID_URL' };
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return { allowed: false, code: 'UNSUPPORTED_PROTOCOL' };
  }

  if (url.username || url.password) {
    return { allowed: false, code: 'CREDENTIALS_NOT_ALLOWED' };
  }

  const host = normalizeHost(url.hostname);

  if (!host) {
    return { allowed: false, code: 'INVALID_URL' };
  }

  const allowedHosts = scope.allowedHosts.map(normalizeHost);
  const excludedHosts = (scope.excludedHosts ?? []).map(normalizeHost);

  if (excludedHosts.includes(host)) {
    return { allowed: false, code: 'HOST_EXCLUDED' };
  }

  if (!allowedHosts.includes(host)) {
    return { allowed: false, code: 'HOST_NOT_EXPLICITLY_ALLOWED' };
  }

  const port = url.port
    ? Number(url.port)
    : url.protocol === 'https:' ? 443 : 80;

  if ((scope.excludedPorts ?? []).includes(port)) {
    return { allowed: false, code: 'PORT_EXCLUDED' };
  }

  if (!scope.allowedPorts.includes(port)) {
    return { allowed: false, code: 'PORT_NOT_ALLOWED' };
  }

  if (!pathIsAllowed(url.pathname, scope.allowedPaths)) {
    return { allowed: false, code: 'PATH_NOT_ALLOWED' };
  }

  if (pathIsExcluded(url.pathname, scope.excludedPaths ?? [])) {
    return { allowed: false, code: 'PATH_EXCLUDED' };
  }

  url.hash = '';

  return {
    allowed: true,
    normalizedUrl: url.toString(),
    host,
    port,
  };
}

