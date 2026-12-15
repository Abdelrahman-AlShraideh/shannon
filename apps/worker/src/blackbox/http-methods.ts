import type { IncomingHttpHeaders } from 'node:http';
import type { HeaderFinding } from './security-headers.js';

/**
 * Interpret the server's Allow header as an informational method inventory.
 * Advertised methods are not proof that the methods are reachable or exploitable.
 */
export function analyzeAllowedMethods(headers: IncomingHttpHeaders): {
  readonly methods: string[];
  readonly findings: HeaderFinding[];
} {
  const rawAllow = headers.allow;
  const value = Array.isArray(rawAllow) ? rawAllow.join(',') : rawAllow ?? '';
  const methods = [...new Set(
    value.split(',')
      .map(method => method.trim().toUpperCase())
      .filter(method => /^[A-Z][A-Z0-9-]{0,31}$/u.test(method)),
  )].sort();

  const potentiallySensitive = methods.filter(method =>
    ['TRACE', 'CONNECT', 'PUT', 'DELETE'].includes(method),
  );

  const findings: HeaderFinding[] = [];
  if (potentiallySensitive.length > 0) {
    findings.push({
      id: 'potentially-sensitive-http-methods-advertised',
      title: 'Potentially sensitive HTTP methods are advertised',
      severity: 'info',
      evidence: `Allow header advertises: ${potentiallySensitive.join(', ')}`,
      recommendation: 'Confirm these methods are required, restrict them to intended routes, and enforce authorization. An Allow header alone does not prove the methods are enabled.',
    });
  }

  return { methods, findings };
}
