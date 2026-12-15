import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { runBlackboxAssessmentActivity, type ActivityInput } from './activities.js';

describe('Temporal Blackbox activity authorization', () => {
  it('rejects activity invocation without an explicit written-authorization attestation', async () => {
    const input: ActivityInput = {
      webUrl: 'https://example.com/',
      repoPath: '/tmp/example',
      workflowId: 'authorization-test',
      sessionId: 'authorization-test',
    };

    await assert.rejects(
      runBlackboxAssessmentActivity(input),
      /explicit written-authorization attestation/,
    );
  });

  it('rejects a negative authorization attestation before any network or filesystem work', async () => {
    const input: ActivityInput = {
      webUrl: 'https://example.com/',
      repoPath: '/tmp/example',
      workflowId: 'authorization-test',
      sessionId: 'authorization-test',
      blackboxAuthorized: false,
    };

    await assert.rejects(
      runBlackboxAssessmentActivity(input),
      /explicit written-authorization attestation/,
    );
  });
});
