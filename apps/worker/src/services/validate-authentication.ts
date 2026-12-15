// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Authentication validation service.
 *
 * Drives a real browser via the playwright-cli skill to confirm
 * user-supplied credentials log in successfully, before the pentest
 * pipeline burns hours on broken auth.
 */

import { constants } from 'node:fs';
import { chmod, lstat, open, rm } from 'node:fs/promises';
import path from 'node:path';
import { defineTool } from '@earendil-works/pi-coding-agent';
import { Type } from 'typebox';
import { runPiPrompt } from '../ai/pi/pi-executor.js';
import type { CapturedSubmitTool } from '../ai/submit-tool.js';
import type { AuditSession } from '../audit/index.js';
import { safeErrorFromUnknown } from '../audit/safe-fields.js';
import { authStateFile } from '../audit/utils.js';
import type { ActivityLogger } from '../types/activity-logger.js';
import type { AgentEndResult } from '../types/audit.js';
import type { DistributedConfig } from '../types/config.js';
import { ErrorCode } from '../types/errors.js';
import type { AgentMetrics } from '../types/metrics.js';
import { err, ok, type Result } from '../types/result.js';
import { PentestError } from './error-handling.js';
import { loadPrompt } from './prompt-manager.js';

const FAILURE_POINTS = ['username_or_password', 'totp_secret', 'out_of_band'] as const;
type AuthFailurePoint = (typeof FAILURE_POINTS)[number];

function isAuthFailurePoint(v: unknown): v is AuthFailurePoint {
  return typeof v === 'string' && (FAILURE_POINTS as readonly string[]).includes(v);
}

interface AuthValidationVerdict {
  login_success: boolean;
  failure_point?: AuthFailurePoint;
  failure_detail?: string;
}

/** Submit tool capturing the login verdict (pi has no JSON-schema output format). */
function createAuthSubmitTool(): CapturedSubmitTool {
  let captured: AuthValidationVerdict | undefined;
  return {
    tool: defineTool({
      name: 'submit_auth_result',
      label: 'Submit Auth Result',
      description: 'Report the login outcome. Call exactly once when the login attempt has concluded.',
      promptSnippet: 'submit_auth_result: record the authentication validation verdict',
      promptGuidelines: [
        'You MUST call submit_auth_result exactly once as your final action.',
        'Set login_success to true only after saving the authenticated browser session.',
      ],
      parameters: Type.Object({
        login_success: Type.Boolean(),
        failure_point: Type.Optional(
          Type.Union([Type.Literal('username_or_password'), Type.Literal('totp_secret'), Type.Literal('out_of_band')]),
        ),
        failure_detail: Type.Optional(
          Type.String({
            maxLength: 250,
            description:
              'Free-form 1-2 sentence diagnostic of what the page showed (error messages, page state) when login failed. Required when login_success is false. Mask any sensitive values.',
          }),
        ),
      }),
      execute: async (_toolCallId, params) => {
        captured = params as AuthValidationVerdict;
        return {
          content: [{ type: 'text' as const, text: 'Auth result recorded.' }],
          details: params,
          terminate: true,
        };
      },
    }),
    getCaptured: () => captured,
    directive:
      '\n\nYou MUST call the submit_auth_result tool exactly once as your final action ' +
      'to deliver the authentication verdict. Do not output JSON as text.',
  };
}

const AGENT_NAME = 'validate-authentication';

export interface ValidateAuthInput {
  readonly distributedConfig: DistributedConfig;
  readonly repoPath: string;
  readonly webUrl: string;
  readonly logger: ActivityLogger;
  readonly auditSession: AuditSession;
  readonly attemptNumber: number;
  readonly deliverablesSubdir?: string;
  readonly promptDir?: string;
  readonly pipelineTestingMode?: boolean;
  readonly cancellationSignal?: AbortSignal;
}

export async function validateAuthentication(
  input: ValidateAuthInput,
): Promise<Result<AgentMetrics | null, PentestError>> {
  const {
    distributedConfig,
    repoPath,
    webUrl,
    logger,
    auditSession,
    attemptNumber,
    deliverablesSubdir,
    promptDir,
    pipelineTestingMode,
    cancellationSignal,
  } = input;

  const authentication = distributedConfig.authentication;
  if (!authentication) {
    return ok(null);
  }

  logger.info('Validating authentication credentials with live browser...', {
    loginUrl: authentication.login_url,
    loginType: authentication.login_type,
  });

  // This is the one place in the pipeline that performs a real login and persists the resulting
  // browser session (cookies/storage) to disk, so downstream agents can reuse it instead of
  // logging in again. Remove any file left by a prior attempt first: verifySavedAuthState below
  // trusts the file's mere presence as proof this run's login succeeded, so a stale leftover
  // would let a failed attempt look like a success. The file itself is deleted again when the
  // workflow ends, so an authenticated session never survives between scans.
  const stateFile = authStateFile(auditSession.sessionMetadata);
  const failAuthStatePreflight = (message: string): Result<AgentMetrics | null, PentestError> => err(
    new PentestError(
      message,
      'validation',
      true,
      { stateFile },
      ErrorCode.AGENT_EXECUTION_FAILED,
    ),
  );
  try {
    if (!await hasRealDirectoryPath(path.dirname(stateFile))) {
      return failAuthStatePreflight('Preflight session-state directory must be a real directory.');
    }
  } catch {
    return failAuthStatePreflight('Preflight session-state directory must exist before browser authentication.');
  }
  await rm(stateFile, { force: true });

  const prompt = await loadPrompt(
    AGENT_NAME,
    { webUrl, repoPath, AUTH_STATE_FILE: stateFile },
    distributedConfig,
    pipelineTestingMode ?? false,
    logger,
    promptDir,
  );

  await auditSession.startAgent(AGENT_NAME, attemptNumber);
  const startTime = Date.now();

  const submitTool = createAuthSubmitTool();
  const result = await runWithRestrictedSavedAuthState(stateFile, () => runPiPrompt(
    prompt,
    repoPath,
    '',
    'Authentication validation',
    AGENT_NAME,
    auditSession,
    logger,
    undefined, // callerTools
    deliverablesSubdir,
    cancellationSignal,
    submitTool,
    attemptNumber,
  ));

  let classification = classifyResult(result, authentication);

  if (classification.ok) {
    // The state file contains live session credentials. Restrict it before any downstream
    // activity is allowed to read it; the workflow removes it at terminal completion.
    const sessionCheck = await verifySavedAuthState(stateFile, logger);
    if (!sessionCheck.ok) {
      classification = sessionCheck;
    }
  }

  const durationMs = Date.now() - startTime;
  const safeError = classification.ok ? undefined : safeErrorFromUnknown(classification.error);
  const endResult: AgentEndResult = {
    attemptNumber,
    duration_ms: durationMs,
    cost_usd: result.cost || 0,
    ...(result.inputTokens !== undefined && { input_tokens: result.inputTokens }),
    ...(result.outputTokens !== undefined && { output_tokens: result.outputTokens }),
    ...(result.cacheReadTokens !== undefined && { cache_read_tokens: result.cacheReadTokens }),
    ...(result.cacheWriteTokens !== undefined && { cache_write_tokens: result.cacheWriteTokens }),
    ...(result.turns !== undefined && { turns: result.turns }),
    success: classification.ok,
    ...(result.model !== undefined && { model: result.model }),
    ...(safeError !== undefined && { error: safeError.message, errorCode: safeError.code }),
  };
  await auditSession.endAgent(AGENT_NAME, endResult);

  if (!classification.ok) {
    return err(classification.error);
  }

  const metrics: AgentMetrics = {
    durationMs,
    inputTokens: result.inputTokens ?? null,
    outputTokens: result.outputTokens ?? null,
    cacheReadTokens: result.cacheReadTokens ?? null,
    cacheWriteTokens: result.cacheWriteTokens ?? null,
    costUsd: result.cost ?? null,
    numTurns: result.turns ?? null,
    ...(result.model !== undefined && { model: result.model }),
  };
  return ok(metrics);
}

async function hasRealDirectoryPath(directoryPath: string): Promise<boolean> {
  const absolutePath = path.resolve(directoryPath);
  const root = path.parse(absolutePath).root;
  let current = root;
  try {
    const rootInfo = await lstat(root);
    if (rootInfo.isSymbolicLink() || !rootInfo.isDirectory()) return false;
    for (const segment of path.relative(root, absolutePath).split(path.sep).filter(Boolean)) {
      current = path.join(current, segment);
      const info = await lstat(current);
      if (info.isSymbolicLink() || !info.isDirectory()) return false;
    }
    return true;
  } catch {
    return false;
  }
}

export async function restrictSavedAuthStatePermissions(stateFile: string): Promise<boolean> {
  let handle: Awaited<ReturnType<typeof open>> | undefined;
  try {
    if (!await hasRealDirectoryPath(path.dirname(stateFile))) return false;
    if (process.platform === 'win32') {
      const linkInfo = await lstat(stateFile);
      if (linkInfo.isSymbolicLink()) return false;
    } else {
      await chmod(path.dirname(stateFile), 0o700);
    }
    const flags = process.platform === 'win32'
      ? 'r'
      : constants.O_RDONLY | constants.O_NOFOLLOW;
    handle = await open(stateFile, flags);
    const metadata = await handle.stat();
    if (!metadata.isFile()) return false;
    if (process.platform !== 'win32') await handle.chmod(0o600);
    return true;
  } catch {
    return false;
  } finally {
    await handle?.close().catch(() => undefined);
  }
}

export async function runWithRestrictedSavedAuthState<T>(
  stateFile: string,
  operation: () => Promise<T>,
): Promise<T> {
  try {
    return await operation();
  } finally {
    await restrictSavedAuthStatePermissions(stateFile);
  }
}

export async function verifySavedAuthState(stateFile: string, logger: ActivityLogger): Promise<Result<void, PentestError>> {
  const fail = (message: string): Result<void, PentestError> => err(
    new PentestError(
      message,
      'validation',
      true,
      { stateFile },
      ErrorCode.AGENT_EXECUTION_FAILED,
    ),
  );

  let handle: Awaited<ReturnType<typeof open>>;
  try {
    if (!await hasRealDirectoryPath(path.dirname(stateFile))) {
      return fail('Preflight session-state parent path must contain only real directories.');
    }
    const parentInfo = await lstat(path.dirname(stateFile));
    if (process.platform !== 'win32' && (parentInfo.mode & 0o077) !== 0) {
      return fail('Preflight session-state directory permissions are too broad.');
    }
    if (process.platform === 'win32') {
      const linkInfo = await lstat(stateFile);
      if (linkInfo.isSymbolicLink()) return fail('Preflight session state must be a regular, non-symlink file.');
    }
    const flags = process.platform === 'win32'
      ? 'r'
      : constants.O_RDONLY | constants.O_NOFOLLOW;
    handle = await open(stateFile, flags);
  } catch {
    return fail('Preflight reported login success but did not save a readable regular session-state file.');
  }

  try {
    const metadata = await handle.stat();
    if (!metadata.isFile()) return fail('Preflight session state must be a regular file.');
    if (metadata.size > 1_000_000) return fail('Preflight session state exceeds the 1 MB safety limit.');
    if (process.platform !== 'win32') await handle.chmod(0o600);

    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let position = 0;
    while (totalBytes <= 1_000_000) {
      const buffer = Buffer.alloc(Math.min(64_000, 1_000_001 - totalBytes));
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, position);
      if (bytesRead === 0) break;
      totalBytes += bytesRead;
      position += bytesRead;
      if (totalBytes > 1_000_000) return fail('Preflight session state exceeds the 1 MB safety limit.');
      chunks.push(buffer.subarray(0, bytesRead));
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    } catch {
      return fail('Preflight saved an authenticated session file that is not valid JSON.');
    }

    const cookies = storageEntries(parsed, 'cookies');
    const origins = storageEntries(parsed, 'origins');
    if (!cookies || !origins) {
      return fail('Preflight saved an authenticated session, but cookies and origins arrays are missing.');
    }

    logger.info('Preflight authenticated session saved', {
      stateFile,
      cookieCount: cookies.length,
      originCount: origins.length,
    });
    return ok(undefined);
  } finally {
    await handle.close();
  }
}

function storageEntries(parsed: unknown, key: 'cookies' | 'origins'): unknown[] | null {
  if (typeof parsed !== 'object' || parsed === null) return null;
  const value = (parsed as Record<string, unknown>)[key];
  return Array.isArray(value) ? value : null;
}

function classifyResult(
  result: import('../ai/pi/pi-executor.js').PiPromptResult,
  authentication: NonNullable<DistributedConfig['authentication']>,
): Result<void, PentestError> {
  if (!result.success) {
    const detail = result.error ?? 'Validator agent terminated unexpectedly.';
    return err(
      new PentestError(
        `Authentication validator failed to run: ${detail}`,
        'validation',
        result.retryable ?? true,
        { originalError: detail, errorType: result.errorType, cost: result.cost },
        ErrorCode.AGENT_EXECUTION_FAILED,
      ),
    );
  }

  if (!result.structuredOutput || typeof result.structuredOutput !== 'object') {
    return err(
      new PentestError(
        'Authentication validator did not return a structured verdict.',
        'validation',
        true,
        { cost: result.cost },
        ErrorCode.AGENT_EXECUTION_FAILED,
      ),
    );
  }

  const verdict = result.structuredOutput as Partial<AuthValidationVerdict>;

  if (verdict.login_success === true) {
    return ok(undefined);
  }

  const failurePoint: AuthFailurePoint = isAuthFailurePoint(verdict.failure_point)
    ? verdict.failure_point
    : 'out_of_band';
  const failureDetail =
    verdict.failure_detail?.trim() || 'Login failed without a specific diagnostic from the validator agent.';

  return err(
    new PentestError(
      `Authentication failed at "${failurePoint}": ${failureDetail}`,
      'config',
      false,
      {
        failurePoint,
        failureDetail,
        loginUrl: authentication.login_url,
        loginType: authentication.login_type,
        cost: result.cost,
      },
      ErrorCode.AUTH_LOGIN_FAILED,
    ),
  );
}
