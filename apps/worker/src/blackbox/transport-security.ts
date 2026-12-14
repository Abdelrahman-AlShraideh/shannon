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
    const insecureScripts = references
      .filter(reference => reference.kind === 'script' && reference.url.startsWith('http:'))
      .map(reference => {
        const url = new URL(reference.url);
        return `${url.origin}${url.pathname}`;
      });
    if (insecureScripts.length > 0) {
      findings.push({
        id: 'mixed-content-script-reference',
        title: 'HTTPS page references scripts over HTTP',
        severity: 'medium',
        evidence: `Insecure script URLs: ${insecureScripts.join(', ')}`,
        recommendation: 'Serve all scripts over HTTPS and remove insecure script references.',
      });
    }

    const insecureForms = references
      .filter(reference => reference.kind === 'form' && reference.url.startsWith('http:'))
      .map(reference => {
        const url = new URL(reference.url);
        return `${url.origin}${url.pathname}`;
      });
    if (insecureForms.length > 0) {
      findings.push({
        id: 'insecure-http-form-action',
        title: 'HTTPS page submits a form to HTTP',
        severity: 'low',
        evidence: `Insecure form actions: ${insecureForms.join(', ')}`,
        recommendation: 'Submit forms only to HTTPS endpoints to protect form data in transit.',
      });
    }
  }

  return findings;
}
