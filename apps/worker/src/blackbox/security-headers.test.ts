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
      'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'referrer-policy': 'strict-origin-when-cross-origin',
      'permissions-policy': 'camera=(), microphone=()',
      'strict-transport-security': 'max-age=31536000; includeSubDomains',
    }, { isHttps: true });

    assert.deepEqual(findings, []);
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
});
