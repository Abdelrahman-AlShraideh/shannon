export interface BlackboxScope {
  readonly allowedHosts: readonly string[];
  readonly excludedHosts?: readonly string[];
  readonly allowedPorts: readonly number[];
  readonly excludedPorts?: readonly number[];
  readonly excludedPaths?: readonly string[];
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
        | 'PATH_EXCLUDED';
    };

const POLICY_KEYS = new Set([
  'allowedHosts',
  'excludedHosts',
  'allowedPorts',
  'excludedPorts',
  'excludedPaths',
]);

function normalizeHost(value: string): string | null {
  const host = value.trim().toLowerCase().replace(/\.$/u, '');

  if (!host || host.includes('*') || host.includes('/') || host.includes(':')) {
    return null;
  }

  try {
    const parsed = new URL(\`https://\${host}\`);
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

/**
 * Return the original path and up to three decoding layers. This deliberately
 * treats malformed escapes, encoded backslashes, controls, and excessive nested
 * encoding as unsafe because reverse proxies and application routers can decode
 * paths at different layers.
 */
function pathVariants(pathname: string): string[] | null {
  const variants = [pathname];
  let current = pathname;

  for (let depth = 0; depth < 3; depth++) {
    let decoded: string;
    try {
      decoded = decodeURIComponent(current);
    } catch {
      return null;
    }

    if (decoded.includes('\\') || /[\u0000-\u001f\u007f]/u.test(decoded)) {
      return null;
    }

    if (decoded === current) return variants;
    variants.push(decoded);
    current = decoded;
  }

  // Fail closed if a fourth decoding pass would still change the path.
  try {
    if (decodeURIComponent(current) !== current) return null;
  } catch {
    return null;
  }

  return variants;
}

function validatePolicy(scope: BlackboxScope): boolean {
  if (!scope || typeof scope !== 'object' || Array.isArray(scope)) {
    return false;
  }

  if (Object.keys(scope).some((key) => !POLICY_KEYS.has(key))) {
    return false;
  }

  if (!isStringArray(scope.allowedHosts) ||
      scope.allowedHosts.length === 0) return false;

  if (!isPortArray(scope.allowedPorts) ||
      scope.allowedPorts.length === 0) return false;

  if (scope.excludedHosts !== undefined &&
      !isStringArray(scope.excludedHosts)) return false;

  if (scope.excludedPorts !== undefined &&
      !isPortArray(scope.excludedPorts)) return false;

  if (scope.excludedPaths !== undefined &&
      !isStringArray(scope.excludedPaths)) return false;

  if (scope.allowedHosts.some((host) => normalizeHost(host) === null)) {
    return false;
  }

  if ((scope.excludedHosts ?? []).some(
    (host) => normalizeHost(host) === null
  )) return false;

  if ((scope.excludedPaths ?? []).some((path) =>
    !path.startsWith('/') || pathVariants(path) === null
  )) return false;

  return true;
}

function pathMatchesPrefix(pathname: string, prefix: string): boolean {
  const normalized = prefix.length > 1
    ? prefix.replace(/\/+$/u, '')
    : prefix;

  return pathname === normalized ||
    pathname.startsWith(normalized === '/' ? '/' : \`\${normalized}/\`);
}

function pathIsExcluded(
  pathname: string,
  excludedPaths: readonly string[],
): boolean {
  const variants = pathVariants(pathname);
  if (variants === null) return true;

  return variants.some(candidate =>
    excludedPaths.some(prefix => {
      const prefixVariants = pathVariants(prefix);
      return prefixVariants === null ||
        prefixVariants.some(normalizedPrefix =>
          pathMatchesPrefix(candidate, normalizedPrefix),
        );
    }),
  );
}

export function validateTargetUrl(
  rawUrl: string,
  scope: BlackboxScope,
): ScopeDecision {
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
