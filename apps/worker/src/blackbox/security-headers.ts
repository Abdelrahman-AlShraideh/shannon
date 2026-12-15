import type { IncomingHttpHeaders } from 'node:http';
import { sanitizeParameterName } from './parameter-analysis.js';

export type HeaderFindingSeverity = 'info' | 'low' | 'medium' | 'high';

export interface HeaderFinding {
  readonly id: string;
  readonly title: string;
  readonly severity: HeaderFindingSeverity;
  readonly evidence: string;
  readonly recommendation: string;
}

export interface HeaderAnalysisOptions {
  readonly isHttps: boolean;
}

function headerValue(headers: IncomingHttpHeaders, name: string): string {
  const value = headers[name.toLowerCase()];
  return Array.isArray(value) ? value.join(', ') : value ?? '';
}

/**
 * Analyze response security headers. Results are hardening observations, not proof
 * of an exploitable vulnerability; callers must preserve that distinction in reports.
 */
export function analyzeSecurityHeaders(
  headers: IncomingHttpHeaders,
  options: HeaderAnalysisOptions,
): HeaderFinding[] {
  const findings: HeaderFinding[] = [];
  const csp = headerValue(headers, 'content-security-policy');
  const xFrameOptions = headerValue(headers, 'x-frame-options');
  const frameAncestors = /(?:^|;)\s*frame-ancestors\s+([^;]+)/iu.exec(csp);
  const xContentType = headerValue(headers, 'x-content-type-options');
  const referrerPolicy = headerValue(headers, 'referrer-policy');
  const permissionsPolicy = headerValue(headers, 'permissions-policy');
  const hsts = headerValue(headers, 'strict-transport-security');
  const corsOrigin = headerValue(headers, 'access-control-allow-origin').trim();
  const corsCredentials = headerValue(headers, 'access-control-allow-credentials').trim().toLowerCase() === 'true';

  if (corsOrigin === '*') {
    findings.push({
      id: 'cors-wildcard-origin',
      title: 'CORS allows requests from any origin',
      severity: corsCredentials ? 'info' : 'low',
      evidence: corsCredentials
        ? 'Access-Control-Allow-Origin is * and Access-Control-Allow-Credentials is true. Browsers reject credentialed CORS responses with a wildcard origin, so this combination is not proof of credential exposure.'
        : 'Access-Control-Allow-Origin is set to *; this permits browser access to non-credentialed responses from arbitrary origins.',
      recommendation: 'If the response contains non-public data, allow only explicitly trusted origins and verify the policy with a browser-based test.',
    });
  } else if (corsOrigin.toLowerCase() === 'null') {
    findings.push({
      id: 'cors-null-origin-allowed',
      title: 'CORS explicitly allows the null origin',
      severity: 'low',
      evidence: 'Access-Control-Allow-Origin is set to null. Sandboxed documents and some local contexts can serialize their origin as null.',
      recommendation: 'Avoid allowing the null origin unless a documented integration requires it; validate the behavior with the intended browser clients.',
    });
  }

  if (options.isHttps && !hsts) {
    findings.push({
      id: 'missing-hsts',
      title: 'Strict-Transport-Security header is missing',
      severity: 'medium',
      evidence: 'No Strict-Transport-Security response header was present.',
      recommendation: 'Configure HSTS after confirming all intended subdomains support HTTPS.',
    });
  }

  if (!csp) {
    findings.push({
      id: 'missing-csp',
      title: 'Content-Security-Policy header is missing',
      severity: 'medium',
      evidence: 'No Content-Security-Policy response header was present.',
      recommendation: 'Deploy a restrictive CSP, starting with report-only mode and tuning required sources.',
    });
  }

  if (csp) {
    const directives = new Map<string, string[]>();
    for (const directive of csp.split(';')) {
      const [name, ...values] = directive.trim().toLowerCase().split(/\s+/u);
      if (name) directives.set(name, values);
    }
    const scriptSources = directives.get('script-src') ??
      directives.get('default-src') ??
      [];
    const unsafeScriptKeywords = scriptSources.filter(value =>
      value === "'unsafe-inline'" || value === "'unsafe-eval'",
    );

    if (unsafeScriptKeywords.length > 0) {
      findings.push({
        id: 'csp-unsafe-script-sources',
        title: 'CSP permits unsafe script execution sources',
        severity: 'medium',
        evidence: `script-src includes: ${unsafeScriptKeywords.join(', ')}`,
        recommendation: 'Remove unsafe-inline and unsafe-eval where possible; use nonces or hashes for required inline scripts.',
      });
    }

    if (scriptSources.includes('*')) {
      findings.push({
        id: 'csp-wildcard-script-source',
        title: 'CSP allows scripts from any origin',
        severity: 'medium',
        evidence: 'script-src or default-src contains a wildcard source.',
        recommendation: 'Restrict script sources to trusted origins and use nonces or hashes where appropriate.',
      });
    }

    if (!directives.has('object-src') ||
        !directives.get('object-src')?.includes("'none'")) {
      findings.push({
        id: 'csp-object-src-not-none',
        title: 'CSP does not explicitly disable object content',
        severity: 'low',
        evidence: directives.has('object-src')
          ? 'An object-src directive was present but did not explicitly disable object content.'
          : 'No object-src directive was present.',
        recommendation: "Set object-src 'none' unless legacy object content is required.",
      });
    }

    if (!directives.has('base-uri')) {
      findings.push({
        id: 'csp-base-uri-missing',
        title: 'CSP does not restrict base URI changes',
        severity: 'low',
        evidence: 'No base-uri directive was present.',
        recommendation: "Set base-uri 'self' or 'none' to reduce the risk of injected base elements changing relative URL resolution.",
      });
    }
  }

  if (!xContentType || xContentType.trim().toLowerCase() !== 'nosniff') {
    findings.push({
      id: 'missing-nosniff',
      title: 'X-Content-Type-Options is missing or not set to nosniff',
      severity: 'low',
      evidence: xContentType
        ? 'X-Content-Type-Options was present but was not set to nosniff.'
        : 'No X-Content-Type-Options response header was present.',
      recommendation: 'Set X-Content-Type-Options: nosniff.',
    });
  }

  if (!frameAncestors && !xFrameOptions) {
    findings.push({
      id: 'missing-clickjacking-protection',
      title: 'No framing restriction was observed',
      severity: 'medium',
      evidence: 'Neither CSP frame-ancestors nor X-Frame-Options was present.',
      recommendation: 'Set CSP frame-ancestors to the minimum required origins; use X-Frame-Options for legacy clients.',
    });
  } else if (frameAncestors?.[1]?.trim() === '*') {
    findings.push({
      id: 'permissive-frame-ancestors',
      title: 'CSP allows framing by any origin',
      severity: 'medium',
      evidence: 'Content-Security-Policy frame-ancestors is set to *.',
      recommendation: 'Restrict frame-ancestors to trusted origins or use none when framing is not required.',
    });
  }

  if (!referrerPolicy) {
    findings.push({
      id: 'missing-referrer-policy',
      title: 'Referrer-Policy header is missing',
      severity: 'low',
      evidence: 'No Referrer-Policy response header was present.',
      recommendation: 'Set a privacy-preserving policy such as strict-origin-when-cross-origin.',
    });
  }

  const setCookie = headers['set-cookie'] ?? [];
  const cookies = Array.isArray(setCookie) ? setCookie : [setCookie];
  const sessionCookies = cookies.flatMap(cookie => {
    const [pair = '', ...attributes] = cookie.split(';');
    const name = pair.split('=', 1)[0]?.trim() ?? '';
    if (!name || !/(session|sess|auth|token|jwt|sid)/iu.test(name)) return [];
    const normalizedAttributes = attributes.map(attribute => attribute.trim().toLowerCase());
    return [{
      name: sanitizeParameterName(name),
      secure: normalizedAttributes.includes('secure'),
      httpOnly: normalizedAttributes.includes('httponly'),
      sameSite: normalizedAttributes.some(attribute => attribute.startsWith('samesite=')),
      sameSiteNone: normalizedAttributes.includes('samesite=none'),
    }];
  });

  const missingSecure = options.isHttps
    ? sessionCookies.filter(cookie => !cookie.secure).map(cookie => cookie.name)
    : [];
  if (missingSecure.length > 0) {
    findings.push({
      id: 'session-cookie-missing-secure',
      title: 'Session-like cookie is missing the Secure attribute',
      severity: 'medium',
      evidence: `Affected cookie names: ${missingSecure.join(', ')}`,
      recommendation: 'Set Secure on session and authentication cookies so browsers send them only over HTTPS.',
    });
  }

  const missingHttpOnly = sessionCookies.filter(cookie => !cookie.httpOnly).map(cookie => cookie.name);
  if (missingHttpOnly.length > 0) {
    findings.push({
      id: 'session-cookie-missing-httponly',
      title: 'Session-like cookie is missing the HttpOnly attribute',
      severity: 'medium',
      evidence: `Affected cookie names: ${missingHttpOnly.join(', ')}`,
      recommendation: 'Set HttpOnly on session and authentication cookies unless client-side script access is explicitly required.',
    });
  }

  const missingSameSite = sessionCookies.filter(cookie => !cookie.sameSite).map(cookie => cookie.name);
  if (missingSameSite.length > 0) {
    findings.push({
      id: 'session-cookie-missing-samesite',
      title: 'Session-like cookie is missing the SameSite attribute',
      severity: 'low',
      evidence: `Affected cookie names: ${missingSameSite.join(', ')}`,
      recommendation: 'Set an appropriate SameSite policy, typically Lax or Strict, based on the authentication flow.',
    });
  }

  const insecureSameSiteNone = sessionCookies
    .filter(cookie => cookie.sameSiteNone && !cookie.secure)
    .map(cookie => cookie.name);
  if (insecureSameSiteNone.length > 0) {
    findings.push({
      id: 'session-cookie-samesite-none-without-secure',
      title: 'Session-like cookie uses SameSite=None without Secure',
      severity: 'medium',
      evidence: `Affected cookie names: ${insecureSameSiteNone.join(', ')}`,
      recommendation: 'Cookies using SameSite=None must also include Secure.',
    });
  }

  if (!permissionsPolicy) {
    findings.push({
      id: 'missing-permissions-policy',
      title: 'Permissions-Policy header is missing',
      severity: 'info',
      evidence: 'No Permissions-Policy response header was present.',
      recommendation: 'Explicitly disable browser features the application does not need.',
    });
  }

  if (!options.isHttps && hsts) {
    findings.push({
      id: 'hsts-observed-over-http',
      title: 'HSTS was observed on an HTTP response',
      severity: 'info',
      evidence: 'Strict-Transport-Security was present on a non-HTTPS response.',
      recommendation: 'Verify HSTS is also sent on HTTPS responses; browsers ignore HSTS received over HTTP.',
    });
  }

  return findings;
}
