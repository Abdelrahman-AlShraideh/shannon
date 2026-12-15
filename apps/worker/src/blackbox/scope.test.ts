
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

  it('enforces explicit allowed path prefixes, including encoded variants', () => {
    const pathScoped: BlackboxScope = {
      ...scope,
      allowedPaths: ['/api/v1/status-lists'],
    };
    assert.equal(validateTargetUrl('https://example.com/api/v1/status-lists', pathScoped).allowed, true);
    assert.equal(validateTargetUrl('https://example.com/api/v1/status-lists/metadata', pathScoped).allowed, true);
    assert.deepEqual(validateTargetUrl('https://example.com/api/v1/users', pathScoped), {
      allowed: false,
      code: 'PATH_NOT_ALLOWED',
    });
    assert.deepEqual(validateTargetUrl('https://example.com/api/v1%2Fusers', pathScoped), {
      allowed: false,
      code: 'PATH_NOT_ALLOWED',
    });
  });

  it('bounds scope policy collections and path sizes', () => {
    const oversizedHosts: BlackboxScope = {
      ...scope,
      allowedHosts: Array.from({ length: 101 }, () => 'example.com'),
    };
    const oversizedPaths: BlackboxScope = {
      ...scope,
      excludedPaths: ['/'.concat('x'.repeat(4096))],
    };

    assert.deepEqual(validateTargetUrl('https://example.com/', oversizedHosts), {
      allowed: false,
      code: 'INVALID_POLICY',
    });
    assert.deepEqual(validateTargetUrl('https://example.com/', oversizedPaths), {
      allowed: false,
      code: 'INVALID_POLICY',
    });
  });

  it('rejects excessively long target URLs before parsing', () => {
    const result = validateTargetUrl(`https://example.com/${'a'.repeat(8192)}`, scope);
    assert.deepEqual(result, { allowed: false, code: 'INVALID_URL' });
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
  it('blocks percent-encoded excluded path segments', () => {
    for (const path of [
      'https://example.com/%61dmin/users',
      'https://example.com/%2561dmin/users',
      'https://example.com/ADMIN/users',
      'https://example.com/admin;session=1',
      'https://example.com/public/../admin/users',
    ]) {
      const result = validateTargetUrl(path, scope);
      assert.deepEqual(result, { allowed: false, code: 'PATH_EXCLUDED' }, path);
    }
  });

  it('fails closed on malformed or excessively encoded paths', () => {
    for (const path of [
      'https://example.com/%zz',
      'https://example.com/%2525252561dmin',
    ]) {
      const result = validateTargetUrl(path, scope);
      assert.deepEqual(result, { allowed: false, code: 'PATH_EXCLUDED' }, path);
    }
  });

  it('does not treat sibling path prefixes as excluded', () => {
    const result = validateTargetUrl('https://example.com/administrator', scope);
    assert.equal(result.allowed, true);
  });

});

