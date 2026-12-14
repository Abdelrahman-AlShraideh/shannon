
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { validateTargetUrl, type BlackboxScope } from './scope.js';

const scope: BlackboxScope = {
  allowedHosts: ['example.com'],
  excludedHosts: ['blocked.example.com'],
  allowedPorts: [80, 443],
  excludedPaths: ['/admin', '/private'],
};

describe('Blackbox Scope Validation', () => {
  it('allows an explicitly authorized host', () => {
    const result = validateTargetUrl('https://example.com/', scope);
    assert.equal(result.allowed, true);
  });

  it('rejects an unauthorized subdomain', () => {
    const result = validateTargetUrl('https://api.example.com/', scope);
    assert.deepEqual(result, {
      allowed: false,
      code: 'HOST_NOT_EXPLICITLY_ALLOWED',
    });
  });

  it('rejects an excluded host', () => {
    const result = validateTargetUrl('https://blocked.example.com/', scope);
    assert.deepEqual(result, {
      allowed: false,
      code: 'HOST_EXCLUDED',
    });
  });

  it('rejects a port outside the allowed list', () => {
    const result = validateTargetUrl('https://example.com:8443/', scope);
    assert.deepEqual(result, {
      allowed: false,
      code: 'PORT_NOT_ALLOWED',
    });
  });

  it('rejects excluded paths', () => {
    const result = validateTargetUrl('https://example.com/admin/users', scope);
    assert.deepEqual(result, {
      allowed: false,
      code: 'PATH_EXCLUDED',
    });
  });

  it('rejects encoded separators that enter an excluded path', () => {
    for (const url of [
      'https://example.com/admin%2Fusers',
      'https://example.com/%61dmin/users',
      'https://example.com/%2561dmin/users',
    ]) {
      assert.deepEqual(validateTargetUrl(url, scope), {
        allowed: false,
        code: 'PATH_EXCLUDED',
      }, url);
    }
  });

  it('fails closed on malformed or encoded backslash paths', () => {
    for (const url of [
      'https://example.com/%ZZ',
      'https://example.com/admin%5Cusers',
    ]) {
      assert.deepEqual(validateTargetUrl(url, scope), {
        allowed: false,
        code: 'PATH_EXCLUDED',
      }, url);
    }
  });

  it('rejects wildcard hosts in policy', () => {
    const invalidScope = {
      ...scope,
      allowedHosts: ['*.example.com'],
    };

    const result = validateTargetUrl(
      'https://example.com/',
      invalidScope,
    );

    assert.deepEqual(result, {
      allowed: false,
      code: 'INVALID_POLICY',
    });
  });

  it('rejects unsupported protocols', () => {
    const result = validateTargetUrl('ftp://example.com/', scope);
    assert.deepEqual(result, {
      allowed: false,
      code: 'UNSUPPORTED_PROTOCOL',
    });
  });

  it('rejects URLs containing credentials', () => {
    const result = validateTargetUrl(
      'https://user:password@example.com/',
      scope,
    );

    assert.deepEqual(result, {
      allowed: false,
      code: 'CREDENTIALS_NOT_ALLOWED',
    });
  });
});

