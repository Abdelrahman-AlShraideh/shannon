import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { analyzePossibleSecretExposure } from './exposure-checks.js';

describe('Possible secret exposure checks', () => {
  it('detects common credential patterns without returning matched values', () => {
    const githubToken = 'ghp_' + 'A'.repeat(36);
    const jwt = 'eyJ' + 'a'.repeat(20) + '.eyJ' + 'b'.repeat(20) + '.' + 'c'.repeat(24);
    const body = `
      const githubToken = "${githubToken}";
      const auth = "${jwt}";
      const api_key = "0123456789abcdefghijklmnop";
    `;

    const findings = analyzePossibleSecretExposure(body, 'text/html');
    const ids = findings.map(finding => finding.id);

    assert.ok(ids.includes('possible-github-token'));
    assert.ok(ids.includes('possible-jwt-exposure'));
    assert.ok(ids.includes('possible-secret-assignment'));
    assert.ok(findings.every(finding => !finding.evidence.includes(githubToken)));
    assert.ok(findings.every(finding => !finding.evidence.includes(jwt)));
  });

  it('detects PEM private key markers but never includes key material', () => {
    const body = '-----BEGIN PRIVATE KEY-----\nFAKE-PRIVATE-KEY-DATA\n-----END PRIVATE KEY-----';
    const findings = analyzePossibleSecretExposure(body, 'text/plain');

    assert.equal(findings[0]?.id, 'possible-private-key-material');
    assert.ok(!findings[0]?.evidence.includes('FAKE-PRIVATE-KEY-DATA'));
  });

  it('detects common debug and directory exposure patterns', () => {
    const body = [
      'Traceback (most recent call last):',
      'at app.controller.run (/srv/app.js:12:4)',
      '<title>Index of /uploads</title>',
      'PHP Version 8.2.1',
    ].join('\\n');
    const findings = analyzePossibleSecretExposure(body, 'text/html');
    const ids = findings.map(finding => finding.id);

    assert.ok(ids.includes('possible-stack-trace-disclosure'));
    assert.ok(ids.includes('possible-directory-listing'));
    assert.ok(ids.includes('possible-phpinfo-disclosure'));
  });

  it('ignores binary and unsupported content types', () => {
    assert.deepEqual(
      analyzePossibleSecretExposure('ghp_' + 'A'.repeat(36), 'image/png'),
      [],
    );
  });

  it('returns no findings for ordinary text', () => {
    assert.deepEqual(
      analyzePossibleSecretExposure('<h1>Hello world</h1>', 'text/html'),
      [],
    );
  });
  it('detects common database error disclosures without retaining diagnostic text', () => {
    const privateDiagnostic = 'SQLSTATE[42S02]: Base table or view not found: private_table_name';
    const findings = analyzePossibleSecretExposure(privateDiagnostic, 'text/html');

    assert.equal(findings[0]?.id, 'possible-database-error-disclosure');
    assert.ok(!JSON.stringify(findings).includes('private_table_name'));
    assert.match(findings[0]?.evidence ?? '', /Values are redacted|pattern matched/iu);
  });

});
