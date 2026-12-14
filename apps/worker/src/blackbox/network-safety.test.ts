
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  isPublicIPAddress,
  validateResolvedHost,
} from './network-safety.js';

describe('Network Safety', () => {
  it('accepts public IPv4', () => {
    assert.equal(isPublicIPAddress('8.8.8.8'), true);
  });

  it('rejects loopback and private IPv4', () => {
    for (const ip of [
      '127.0.0.1',
      '192.168.1.10',
      '10.0.0.1',
      '172.16.0.1',
      '169.254.1.1',
    ]) {
      assert.equal(isPublicIPAddress(ip), false, ip);
    }
  });

  it('accepts public IPv6', () => {
    assert.equal(isPublicIPAddress('2606:4700:4700::1111'), true);
  });

  it('rejects unsafe IPv6', () => {
    for (const ip of ['::1', 'fd00::1', 'fe80::1', '::ffff:127.0.0.1']) {
      assert.equal(isPublicIPAddress(ip), false, ip);
    }
  });

  it('accepts a hostname resolving to public IPs', async () => {
    const result = await validateResolvedHost(
      'example.com',
      async () => [{ address: '93.184.216.34', family: 4 }],
    );

    assert.equal(result.safe, true);
  });

  it('rejects a private DNS answer', async () => {
    const result = await validateResolvedHost(
      'example.com',
      async () => [{ address: '192.168.1.10', family: 4 }],
    );

    assert.deepEqual(result, {
      safe: false,
      code: 'NON_PUBLIC_IP',
    });
  });

  it('rejects mixed public and private DNS answers', async () => {
    const result = await validateResolvedHost(
      'example.com',
      async () => [
        { address: '93.184.216.34', family: 4 },
        { address: '127.0.0.1', family: 4 },
      ],
    );

    assert.deepEqual(result, {
      safe: false,
      code: 'MIXED_PUBLIC_AND_PRIVATE_IPS',
    });
  });

  it('fails closed on DNS errors', async () => {
    const result = await validateResolvedHost(
      'example.com',
      async () => {
        throw new Error('DNS failed');
      },
    );

    assert.deepEqual(result, {
      safe: false,
      code: 'DNS_RESOLUTION_FAILED',
    });
  });

  it('rejects IP literals as hostnames', async () => {
    const result = await validateResolvedHost('127.0.0.1');

    assert.deepEqual(result, {
      safe: false,
      code: 'INVALID_HOST',
    });
  });
});

describe('Reserved IP ranges', () => {
  it('rejects reserved and documentation IPv4 ranges', () => {
    for (const ip of [
      '0.0.0.1',
      '100.64.0.1',
      '192.0.0.8',
      '192.0.2.1',
      '192.88.99.1',
      '198.18.0.1',
      '198.51.100.1',
      '203.0.113.1',
      '240.0.0.1',
    ]) {
      assert.equal(isPublicIPAddress(ip), false, ip);
    }
  });

  it('accepts valid global IPv6 addresses in the 3xxx range', () => {
    assert.equal(isPublicIPAddress('3000::1'), true);
  });

  it('rejects IPv6 documentation and transition ranges', () => {
    for (const ip of [
      '2001:db8::1',
      '2001::1',
      '2002::1',
      '3fff::1',
      '64:ff9b::808:808',
    ]) {
      assert.equal(isPublicIPAddress(ip), false, ip);
    }
  });

  it('rejects DNS answers with an incorrect address family', async () => {
    const result = await validateResolvedHost(
      'example.com',
      async () => [
        { address: '93.184.216.34', family: 6 },
      ],
    );

    assert.deepEqual(result, {
      safe: false,
      code: 'NON_PUBLIC_IP',
    });
  });
});
