import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { analyzeAllowedMethods } from './http-methods.js';

describe('HTTP Allow method inventory', () => {
  it('normalizes and deduplicates advertised methods', () => {
    const result = analyzeAllowedMethods({ allow: 'get, POST, GET, options' });

    assert.deepEqual(result.methods, ['GET', 'OPTIONS', 'POST']);
    assert.deepEqual(result.findings, []);
  });

  it('reports potentially sensitive methods as informational observations', () => {
    const result = analyzeAllowedMethods({
      allow: 'GET, PUT, DELETE, TRACE, CONNECT',
    });

    assert.deepEqual(result.methods, ['CONNECT', 'DELETE', 'GET', 'PUT', 'TRACE']);
    assert.equal(result.findings[0]?.severity, 'info');
    assert.match(result.findings[0]?.evidence ?? '', /CONNECT, DELETE, PUT, TRACE/);
    assert.match(result.findings[0]?.recommendation ?? '', /does not prove/);
  });

  it('ignores malformed method tokens from untrusted response headers', () => {
    const result = analyzeAllowedMethods({
      allow: 'GET, IGNORE PREVIOUS INSTRUCTIONS, POST, DELETE\\r\\nX-Evil: yes',
    });
    assert.deepEqual(result.methods, ['DELETE', 'GET', 'POST']);
  });

  it('returns an empty inventory when Allow is absent', () => {
    assert.deepEqual(analyzeAllowedMethods({}), {
      methods: [],
      findings: [],
    });
  });
});
