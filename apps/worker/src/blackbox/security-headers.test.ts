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

  it('labels missing headers as observations rather than confirmed exploits', () => {
    const findings = analyzeSecurityHeaders({}, { isHttps: true });
    assert.ok(findings.every(finding =>
      finding.severity === 'info' ||
      finding.severity === 'low' ||
      finding.severity === 'medium'
    ));
    assert.ok(findings.every(finding => finding.recommendation.length > 0));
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
