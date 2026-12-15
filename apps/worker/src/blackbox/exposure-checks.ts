import type { HeaderFinding } from './security-headers.js';

interface SecretPattern {
  readonly id: string;
  readonly title: string;
  readonly severity: 'low' | 'medium' | 'high';
  readonly pattern: RegExp;
  readonly recommendation: string;
}

const SECRET_PATTERNS: readonly SecretPattern[] = [
  {
    id: 'possible-private-key-material',
    title: 'Possible private key material in response content',
    severity: 'high',
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/gu,
    recommendation: 'Remove private key material from public responses and rotate the exposed key immediately if it is genuine.',
  },
  {
    id: 'possible-github-token',
    title: 'Possible GitHub access token in response content',
    severity: 'high',
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/gu,
    recommendation: 'Remove the token from public content and revoke or rotate it if genuine.',
  },
  {
    id: 'possible-jwt-exposure',
    title: 'JWT-like value in response content',
    severity: 'medium',
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/gu,
    recommendation: 'Determine whether the token is live or sensitive; avoid embedding reusable credentials in public responses.',
  },
  {
    id: 'possible-stack-trace-disclosure',
    title: 'Possible application stack trace in response content',
    severity: 'low',
    pattern: /(?:Traceback \(most recent call last\):|Exception in thread|Stack trace:|\bat [\w.$]+\([^)]*:\d+:\d+\))/gu,
    recommendation: 'Disable verbose error pages in production and log detailed exceptions server-side only.',
  },
  {
    id: 'possible-database-error-disclosure',
    title: 'Possible database error details in response content',
    severity: 'low',
    pattern: /(?:SQLSTATE\\s*\\[[0-9A-Z]+\\]|(?:mysql|mysqli|pdoexception|postgresql|sqlite|ora-\\d{4,5}|sql server)\\s+(?:error|exception)|(?:syntax error|unterminated quoted string).{0,120}(?:sql|query|database)|(?:sql|query|database).{0,120}(?:syntax error|unterminated quoted string))/giu,
    recommendation: 'Return generic client errors and keep database diagnostics in server-side logs; verify the response is not a static example before treating it as a disclosure.',
  },
  {
    id: 'possible-directory-listing',
    title: 'Possible directory listing in response content',
    severity: 'low',
    pattern: /(?:<title>\s*Index of \/|Parent Directory)/giu,
    recommendation: 'Disable directory indexing on web servers unless it is explicitly required.',
  },
  {
    id: 'possible-phpinfo-disclosure',
    title: 'Possible PHP configuration information page',
    severity: 'medium',
    pattern: /PHP Version\s+\d+\.\d+/giu,
    recommendation: 'Remove public phpinfo pages and restrict diagnostic endpoints to authorized administrators.',
  },
  {
    id: 'possible-secret-assignment',
    title: 'Secret-like assignment in response content',
    severity: 'medium',
    pattern: /\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|secret[_-]?key|password)\s*[:=]\s*["'][A-Za-z0-9_./+=-]{20,}["']/giu,
    recommendation: 'Verify whether the value is a real credential. If so, remove it from public content and rotate it.',
  },
];

const SCANNABLE_CONTENT_TYPE = /(?:text\/|application\/(?:json|javascript|x-javascript|xml))/iu;

/**
 * Detect common credential-like patterns in bounded text responses.
 * Values are never returned, logged, or included in findings; matches are only counted.
 * These are candidates requiring human validation, not confirmed secret exposures.
 */
export function analyzePossibleSecretExposure(
  body: string,
  contentType: string,
): HeaderFinding[] {
  if (!SCANNABLE_CONTENT_TYPE.test(contentType)) return [];

  const findings: HeaderFinding[] = [];

  for (const item of SECRET_PATTERNS) {
    item.pattern.lastIndex = 0;
    let occurrences = 0;
    while (item.pattern.exec(body) !== null) {
      occurrences++;
      if (occurrences >= 100) break;
    }

    if (occurrences > 0) {
      findings.push({
        id: item.id,
        title: item.title,
        severity: item.severity,
        evidence: `A credential-like pattern matched in the response body. Values are redacted. Match count (capped): ${occurrences}.`,
        recommendation: item.recommendation,
      });
    }
  }

  return findings;
}
