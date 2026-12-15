import type { DiscoveredReference } from './crawler.js';
import type { HeaderFinding } from './security-headers.js';

/**
 * Detect HTTPS downgrade redirects and insecure references on HTTPS pages.
 * These are configuration observations, not proof of a browser exploit.
 */
export function analyzeTransportSecurity(
  requestedUrl: string,
  finalUrl: string,
  references: readonly DiscoveredReference[] = [],
): HeaderFinding[] {
  const findings: HeaderFinding[] = [];
  let requested: URL;
  let final: URL;

  try {
    requested = new URL(requestedUrl);
    final = new URL(finalUrl);
  } catch {
    return findings;
  }

  if (requested.protocol === 'https:' && final.protocol === 'http:') {
    findings.push({
      id: 'https-downgrade-redirect',
      title: 'HTTPS request was redirected to HTTP',
      severity: 'medium',
      evidence: `Request began at ${requested.origin} and ended at ${final.origin}.`,
      recommendation: 'Keep redirects on HTTPS and enforce HTTPS consistently with HSTS.',
    });
  }

  if (final.protocol === 'https:') {
    const insecureScripts = [...new Set(references
      .filter(reference => reference.kind === 'script' && reference.url.startsWith('http:'))
      .map(reference => new URL(reference.url).origin))];
    if (insecureScripts.length > 0) {
      findings.push({
        id: 'mixed-content-script-reference',
        title: 'HTTPS page references scripts over HTTP',
        severity: 'medium',
        evidence: `Insecure script origins: ${insecureScripts.join(', ')}. URL paths and query data are omitted.`,
        recommendation: 'Serve all scripts over HTTPS and remove insecure script references.',
      });
    }

    const insecureForms = [...new Set(references
      .filter(reference => reference.kind === 'form' && reference.url.startsWith('http:'))
      .map(reference => new URL(reference.url).origin))];
    if (insecureForms.length > 0) {
      findings.push({
        id: 'insecure-http-form-action',
        title: 'HTTPS page submits a form to HTTP',
        severity: 'low',
        evidence: `Insecure form-action origins: ${insecureForms.join(', ')}. URL paths and query data are omitted.`,
        recommendation: 'Submit forms only to HTTPS endpoints to protect form data in transit.',
      });
    }
  }

  return findings;
}
