import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { analyzeSecurityHeaders } from './security-headers.js';

describe('Passive security header analysis', () => {
  it('reports missing baseline headers for HTTPS responses', () => {
    const findings = analyzeSecurityHeaders({}, { isHttps: true });
    const ids = findings.map(finding => finding.id);

    assert.ok(ids.includes('missing-hsts'));
    assert.ok(ids.includes('missing-csp'));
    assert.ok(ids.includes('missing-nosniff'));
    assert.ok(ids.includes('missing-clickjacking-protection'));
    assert.ok(ids.includes('missing-referrer-policy'));
    assert.ok(ids.includes('missing-permissions-policy'));
  });

  it('does not report missing HSTS for HTTP responses', () => {
    const findings = analyzeSecurityHeaders({}, { isHttps: false });
    assert.ok(!findings.some(finding => finding.id === 'missing-hsts'));
  });

  it('recognizes CSP frame-ancestors and nosniff protections', () => {
    const findings = analyzeSecurityHeaders({
      'content-security-policy': "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'",
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'referrer-policy': 'strict-origin-when-cross-origin',
      'permissions-policy': 'camera=(), microphone=()',
      'strict-transport-security': 'max-age=31536000; includeSubDomains',
    }, { isHttps: true });

    assert.deepEqual(findings, []);
  });

  it('reports unsafe script sources and missing CSP hardening directives', () => {
    const findings = analyzeSecurityHeaders({
      'content-security-policy': "default-src *; script-src 'self' 'unsafe-inline' 'unsafe-eval'",
    }, { isHttps: true });
    const ids = findings.map(finding => finding.id);

    assert.ok(ids.includes('csp-unsafe-script-sources'));
    assert.ok(ids.includes('csp-object-src-not-none'));
    assert.ok(ids.includes('csp-base-uri-missing'));
  });

  it('flags a wildcard frame-ancestors directive', () => {
    const findings = analyzeSecurityHeaders({
      'content-security-policy': 'default-src self; frame-ancestors *',
    }, { isHttps: true });

    assert.ok(findings.some(finding => finding.id === 'permissive-frame-ancestors'));
  });

  it('records wildcard CORS as a low-impact observation, not a confirmed vulnerability', () => {
    const findings = analyzeSecurityHeaders({
      'access-control-allow-origin': '*',
    }, { isHttps: true });
    const cors = findings.find(finding => finding.id === 'cors-wildcard-origin');
    assert.equal(cors?.severity, 'low');
    assert.match(cors?.evidence ?? '', /non-credentialed responses/);
  });

  it('does not misrepresent wildcard CORS with credentials as credential exposure', () => {
    const findings = analyzeSecurityHeaders({
      'access-control-allow-origin': '*',
      'access-control-allow-credentials': 'true',
    }, { isHttps: true });
    const cors = findings.find(finding => finding.id === 'cors-wildcard-origin');
    assert.equal(cors?.severity, 'info');
    assert.match(cors?.evidence ?? '', /Browsers reject credentialed CORS responses/);
  });

  it('records explicit null-origin CORS policies for manual review', () => {
    const findings = analyzeSecurityHeaders({
      'access-control-allow-origin': 'null',
    }, { isHttps: true });
    assert.ok(findings.some(finding => finding.id === 'cors-null-origin-allowed'));
  });

  it('labels missing headers as observations rather than confirmed exploits', () => {
    const findings = analyzeSecurityHeaders({}, { isHttps: true });
    assert.ok(findings.every(finding =>
      finding.severity === 'info' ||
      finding.severity === 'low' ||
      finding.severity === 'medium'
    ));
    assert.ok(findings.every(finding => finding.recommendation.length > 0));
  });

  it('does not persist raw response header values in evidence', () => {
    const findings = analyzeSecurityHeaders({
      'x-content-type-options': 'Bearer private-secret',
      'content-security-policy': "default-src 'self'; object-src private-secret",
    }, { isHttps: true });
    const evidence = findings.map(finding => finding.evidence).join(' ');

    assert.ok(!evidence.includes('private-secret'));
    assert.ok(evidence.includes('object-src directive was present'));
  });

  it('checks security attributes on session-like cookies', () => {
    const findings = analyzeSecurityHeaders({
      'set-cookie': ['sessionId=abc123; Path=/; SameSite=Lax'],
    }, { isHttps: true });
    const ids = findings.map(finding => finding.id);

    assert.ok(ids.includes('session-cookie-missing-secure'));
    assert.ok(ids.includes('session-cookie-missing-httponly'));
    assert.ok(!ids.includes('session-cookie-missing-samesite'));
  });

  it('redacts session cookie names and never includes cookie values in evidence', () => {
    const findings = analyzeSecurityHeaders({
      'set-cookie': ['sessionId=private-cookie-value; Path=/'],
    }, { isHttps: true });
    const evidence = findings.map(finding => finding.evidence).join(' ');

    assert.ok(!evidence.includes('sessionId'));
    assert.ok(!evidence.includes('private-cookie-value'));
    assert.ok(evidence.includes('[REDACTED]'));
  });

  it('flags SameSite=None cookies without Secure', () => {
    const findings = analyzeSecurityHeaders({
      'set-cookie': ['authToken=abc123; Path=/; HttpOnly; SameSite=None'],
    }, { isHttps: true });

    assert.ok(findings.some(finding =>
      finding.id === 'session-cookie-samesite-none-without-secure'
    ));
  });

  it('does not flag non-session cookies for missing HttpOnly', () => {
    const findings = analyzeSecurityHeaders({
      'set-cookie': ['theme=dark; Path=/'],
    }, { isHttps: true });

    assert.ok(!findings.some(finding =>
      finding.id === 'session-cookie-missing-httponly'
    ));
  });
});
