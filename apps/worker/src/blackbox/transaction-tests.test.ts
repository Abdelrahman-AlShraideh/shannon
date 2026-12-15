import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { runSafeTransactionSuite } from './transaction-tests.js';
import type { SafeRequest } from './crawler.js';
import type { BlackboxScope } from './scope.js';

const scope: BlackboxScope = { allowedHosts: ['example.com'], allowedPorts: [443] };

describe('Safe transaction test engine', () => {
  it('runs bounded read-only steps and records only redacted response metadata', async () => {
    const calls: Array<{ url: string; method: string; headers?: Readonly<Record<string, string>> }> = [];
    const request: SafeRequest = async (url, _scope, options = {}) => {
      calls.push({ url, method: options.method ?? 'GET', ...(options.headers && { headers: options.headers }) });
      return {
        url,
        statusCode: calls.length === 1 ? 200 : 204,
        headers: { 'content-type': 'application/json' },
        body: Buffer.from('secret-response-body'),
        redirects: 0,
      };
    };

    const result = await runSafeTransactionSuite({
      contexts: {
        analyst: { origin: 'https://example.com', headers: { authorization: 'Bearer private-token' } },
      },
      scenarios: [{
        id: 'profile-read',
        steps: [
          { id: 'read-profile', url: 'https://example.com/api/profile?token=private-query', context: 'analyst' },
          { id: 'read-settings', url: 'https://example.com/api/settings', method: 'HEAD', context: 'analyst', expectedStatusCodes: [204] },
        ],
      }],
    }, scope, {}, request);

    assert.equal(result.status, 'passed');
    assert.equal(result.scenarios[0]?.steps.length, 2);
    assert.equal(calls[0]?.method, 'GET');
    assert.equal(calls[1]?.method, 'HEAD');
    const serialized = JSON.stringify(result);
    assert.ok(!serialized.includes('private-token'));
    assert.ok(!serialized.includes('private-query'));
    assert.ok(!serialized.includes('secret-response-body'));
    assert.ok(serialized.includes('%5BREDACTED%5D'));
  });

  it('blocks credentials from being used with a different origin', async () => {
    let requests = 0;
    const request: SafeRequest = async () => {
      requests++;
      throw new Error('request must not run');
    };
    const result = await runSafeTransactionSuite({
      contexts: { user: { origin: 'https://example.com', headers: { authorization: 'Bearer private-token' } } },
      scenarios: [{
        id: 'cross-origin',
        steps: [{ id: 'leak', url: 'https://other.example/api/profile', context: 'user' }],
      }],
    }, scope, {}, request);

    assert.equal(requests, 0);
    assert.equal(result.status, 'needs-review');
    assert.equal(result.scenarios[0]?.steps[0]?.errorCode, 'AUTH_CONTEXT_ORIGIN_MISMATCH');
  });

  it('compares owner and second test identity without retaining response bodies', async () => {
    const calls: Array<{ authorization: string | undefined; method: string }> = [];
    const request: SafeRequest = async (url, _scope, options = {}) => {
      calls.push({
        authorization: options.headers?.authorization,
        method: options.method ?? 'GET',
      });
      return {
        url,
        statusCode: calls.length === 1 ? 200 : 403,
        headers: {},
        body: Buffer.from('private response body'),
        redirects: 0,
      };
    };
    const result = await runSafeTransactionSuite({
      scenarios: [],
      contexts: {
        owner: { origin: 'https://example.com', headers: { authorization: 'Bearer owner-test-token' } },
        other: { origin: 'https://example.com', headers: { authorization: 'Bearer other-test-token' } },
      },
      authorizationChecks: [{
        id: 'owned-record',
        url: 'https://example.com/api/records/record-created-by-owner',
        ownerContext: 'owner',
        otherContext: 'other',
      }],
    }, scope, {}, request);

    assert.equal(result.status, 'passed');
    assert.deepEqual(calls.map(call => call.method), ['GET', 'GET']);
    assert.deepEqual(calls.map(call => call.authorization), ['Bearer owner-test-token', 'Bearer other-test-token']);
    assert.deepEqual(result.authorizationChecks[0], {
      id: 'owned-record',
      url: 'https://example.com/api/records/record-created-by-owner',
      status: 'passed',
      ownerStatusCode: 200,
      otherStatusCode: 403,
    });
    assert.doesNotMatch(JSON.stringify(result), /owner-test-token|other-test-token|private response body/u);
  });

  it('marks a record readable by both designated identities as a review lead', async () => {
    let calls = 0;
    const request: SafeRequest = async url => ({
      url,
      statusCode: ++calls === 1 ? 200 : 200,
      headers: {},
      body: Buffer.alloc(0),
      redirects: 0,
    });
    const result = await runSafeTransactionSuite({
      scenarios: [],
      contexts: {
        owner: { origin: 'https://example.com' },
        other: { origin: 'https://example.com' },
      },
      authorizationChecks: [{
        id: 'record-boundary',
        url: 'https://example.com/api/records/owned-by-owner',
        ownerContext: 'owner',
        otherContext: 'other',
      }],
    }, scope, {}, request);

    assert.equal(result.status, 'needs-review');
    assert.equal(result.authorizationChecks[0]?.status, 'needs-review');
    assert.equal(result.authorizationChecks[0]?.ownerStatusCode, 200);
    assert.equal(result.authorizationChecks[0]?.otherStatusCode, 200);
  });

  it('blocks state-changing paths and stops the scenario before sending requests', async () => {
    let requests = 0;
    const request: SafeRequest = async () => {
      requests++;
      throw new Error('request must not run');
    };
    const result = await runSafeTransactionSuite({
      scenarios: [{
        id: 'state-change',
        steps: [
          { id: 'logout', url: 'https://example.com/account/logout' },
          { id: 'after-logout', url: 'https://example.com/api/profile' },
        ],
      }],
    }, scope, {}, request);

    assert.equal(requests, 0);
    assert.equal(result.scenarios[0]?.steps.length, 1);
    assert.equal(result.scenarios[0]?.steps[0]?.errorCode, 'UNSAFE_TRANSACTION_URL');
  });

  it('rejects non-HTTPS credential contexts and oversized suites', async () => {
    await assert.rejects(
      runSafeTransactionSuite({
        contexts: { user: { origin: 'http://example.com', headers: { authorization: 'Bearer token' } } },
        scenarios: [{ id: 'one', steps: [{ id: 'read', url: 'http://example.com/', context: 'user' }] }],
      }, { allowedHosts: ['example.com'], allowedPorts: [80] }),
      /require HTTPS/,
    );
    await assert.rejects(
      runSafeTransactionSuite({
        scenarios: Array.from({ length: 21 }, (_, index) => ({
          id: `scenario-${index}`,
          steps: [{ id: 'read', url: 'https://example.com/' }],
        })),
      }, scope),
      /1 to 20/,
    );
  });
  it('discovers only owner test records and compares access under a second test identity without retaining identifiers', async () => {
    const calls: Array<{ url: string; authorization: string | undefined }> = [];
    const request: SafeRequest = async (url, _scope, options = {}) => {
      calls.push({ url, authorization: options.headers?.authorization });
      const statusCode = calls.length === 1 ? 200 : calls.length === 2 ? 200 : 200;
      const body = calls.length === 1
        ? Buffer.from(JSON.stringify({ items: [{ id: 'private-record-alpha' }, { id: 'private-record-beta' }] }))
        : Buffer.alloc(0);
      return { url, statusCode, headers: {}, body, redirects: 0 };
    };

    const result = await runSafeTransactionSuite({
      scenarios: [],
      contexts: {
        owner: { origin: 'https://example.com', headers: { authorization: 'Bearer owner-test-token' } },
        other: { origin: 'https://example.com', headers: { authorization: 'Bearer other-test-token' } },
      },
      authorizationDiscoveries: [{
        id: 'owned-records',
        collectionUrl: 'https://example.com/api/records',
        ownerContext: 'owner',
        otherContext: 'other',
        recordsPointer: '/items',
        idField: 'id',
        itemUrlTemplate: 'https://example.com/api/records/{id}',
        maxRecords: 1,
      }],
    }, scope, { minRequestIntervalMs: 0 }, request);

    assert.deepEqual(calls.map(call => call.authorization), [
      'Bearer owner-test-token',
      'Bearer owner-test-token',
      'Bearer other-test-token',
    ]);
    assert.equal(calls.length, 3);
    assert.equal(result.authorizationDiscoveries[0]?.recordsDiscovered, 1);
    assert.equal(result.authorizationDiscoveries[0]?.recordsTested, 1);
    assert.equal(result.authorizationDiscoveries[0]?.otherIdentityAccessible, 1);
    assert.equal(result.authorizationDiscoveries[0]?.status, 'needs-review');
    const serialized = JSON.stringify(result);
    assert.ok(!serialized.includes('private-record-alpha'));
    assert.ok(!serialized.includes('private-record-beta'));
    assert.ok(!serialized.includes('owner-test-token'));
    assert.ok(!serialized.includes('other-test-token'));
  });

});
