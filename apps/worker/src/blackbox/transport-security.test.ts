import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { analyzeTransportSecurity } from './transport-security.js';

describe('Transport security observations', () => {
  it('detects HTTPS downgrade redirects', () => {
    const findings = analyzeTransportSecurity(
      'https://example.com/',
      'http://example.com/',
    );

    assert.ok(findings.some(finding => finding.id === 'https-downgrade-redirect'));
  });

  it('detects insecure script references on HTTPS pages', () => {
    const findings = analyzeTransportSecurity(
      'https://example.com/',
      'https://example.com/',
      [{
        url: 'http://cdn.example.com/app.js?token=secret',
        kind: 'script',
      }],
    );

    const finding = findings.find(item => item.id === 'mixed-content-script-reference');
    assert.ok(finding);
    assert.ok(!finding.evidence.includes('secret'));
    assert.match(finding.evidence, /http:\/\/cdn\.example\.com/);
    assert.ok(!finding.evidence.includes('/app.js'));
  });

  it('detects HTTP form actions without submitting the form', () => {
    const findings = analyzeTransportSecurity(
      'https://example.com/login',
      'https://example.com/login',
      [{
        url: 'http://example.com/login?return=secret',
        kind: 'form',
        method: 'POST',
        parameters: ['username', 'password'],
      }],
    );

    const finding = findings.find(item => item.id === 'insecure-http-form-action');
    assert.ok(finding);
    assert.ok(!finding.evidence.includes('secret'));
    assert.match(finding.evidence, /http:\/\/example\.com/);
    assert.ok(!finding.evidence.includes('/login'));
  });

  it('does not flag HTTPS-only references', () => {
    const findings = analyzeTransportSecurity(
      'https://example.com/',
      'https://example.com/',
      [{ url: 'https://example.com/app.js', kind: 'script' }],
    );

    assert.deepEqual(findings, []);
  });
});
