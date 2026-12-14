import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { validateTarget } from './target-validator.js';
import type { BlackboxScope } from './scope.js';

const scope: BlackboxScope = {
  allowedHosts: ['example.com'],
  excludedHosts: ['blocked.example.com'],
  allowedPorts: [80, 443],
  excludedPaths: ['/admin', '/private'],
};

describe('Target Validator Integration', () => {
  it('allows an authorized host with public DNS', async () => {
    const result = await validateTarget(
      'https://example.com/',
      scope,
      async () => [
        { address: '93.184.216.34', family: 4 },
      ],
    );

    assert.deepEqual(result, {
      allowed: true,
      url: 'https://example.com/',
      hostname: 'example.com',
      addresses: ['93.184.216.34'],
    });
  });

  it('blocks a host outside scope before DNS resolution', async () => {
    let resolverCalled = false;

    const result = await validateTarget(
      'https://evil.com/',
      scope,
      async () => {
        resolverCalled = true;
        return [{ address: '93.184.216.34', family: 4 }];
      },
    );

    assert.deepEqual(result, {
      allowed: false,
      stage: 'scope',
      reason: 'HOST_NOT_EXPLICITLY_ALLOWED',
    });

    assert.equal(resolverCalled, false);
  });

  it('blocks private DNS results', async () => {
    const result = await validateTarget(
      'https://example.com/',
      scope,
      async () => [
        { address: '127.0.0.1', family: 4 },
      ],
    );

    assert.deepEqual(result, {
      allowed: false,
      stage: 'network',
      reason: 'NON_PUBLIC_IP',
    });
  });

  it('blocks excluded paths before DNS resolution', async () => {
    let resolverCalled = false;

    const result = await validateTarget(
      'https://example.com/admin',
      scope,
      async () => {
        resolverCalled = true;
        return [{ address: '93.184.216.34', family: 4 }];
      },
    );

    assert.equal(result.allowed, false);

    if (!result.allowed) {
      assert.equal(result.stage, 'scope');
      assert.equal(result.reason, 'PATH_EXCLUDED');
    }

    assert.equal(resolverCalled, false);
  });

  it('blocks mixed public and private DNS answers', async () => {
    const result = await validateTarget(
      'https://example.com/',
      scope,
      async () => [
        { address: '93.184.216.34', family: 4 },
        { address: '192.168.1.10', family: 4 },
      ],
    );

    assert.deepEqual(result, {
      allowed: false,
      stage: 'network',
      reason: 'MIXED_PUBLIC_AND_PRIVATE_IPS',
    });
  });
});
