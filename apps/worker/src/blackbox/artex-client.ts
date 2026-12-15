import { validateTarget } from './target-validator.js';
import type { BlackboxScope } from './scope.js';
import type { BlackboxReport } from './report.js';

export interface ArtexClientOptions {
  readonly baseUrl: string;
  readonly token?: string;
  readonly username?: string;
  readonly password?: string;
  readonly timeoutMs?: number;
}

export interface ArtexTaskInput {
  readonly targetUrl: string;
  readonly report: BlackboxReport;
  readonly scope: BlackboxScope;
  readonly resolver?: (hostname: string) => Promise<Array<{ address: string; family: number }>>;
  readonly timeoutSeconds?: number;
}

export interface ArtexTaskResult {
  readonly taskId: string;
  readonly scopeId: number;
  readonly scopeKind: 'subdomain';
  readonly targetHost: string;
  readonly turbo: false;
  readonly targetGate: true;
  readonly tasksUrl: string;
}

type FetchLike = typeof fetch;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function normalizeBaseUrl(raw: string): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error('ARTEX base URL must be an absolute URL.');
  }

  const loopbackHttp = url.protocol === 'http:' &&
    ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);

  if (
    (url.protocol !== 'https:' && !loopbackHttp) ||
    url.username || url.password || url.search || url.hash
  ) {
    throw new Error('ARTEX must use HTTPS, or loopback HTTP for a local instance; credentials, query strings, and fragments are not allowed in the base URL.');
  }

  return url.toString().replace(/\/+$/u, '');
}

async function readLimitedText(response: Response, maxBytes: number): Promise<string> {
  if (!response.body) return '';
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let totalBytes = 0;
  let text = '';

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel();
        throw new Error('ARTEX API response exceeded the 128 KB limit.');
      }
      text += decoder.decode(value, { stream: true });
    }
    return text + decoder.decode();
  } finally {
    reader.releaseLock();
  }
}

async function readJsonResponse(response: Response): Promise<unknown> {
  if (!response.ok) {
    throw new Error(`ARTEX API returned HTTP ${response.status}.`);
  }
  const text = await readLimitedText(response, 128_000);
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new Error('ARTEX API returned malformed JSON.');
  }
}

/**
 * Creates an ARTEX coverage task with explicit operator scope.
 *
 * ARTEX's domain egress allowlist is suffix-based and not port-restricted:
 * approving a subdomain can also permit its descendants and any port. Callers
 * must obtain an explicit acknowledgement before invoking this adapter.
 */
export async function createArtexCoverageTask(
  options: ArtexClientOptions,
  input: ArtexTaskInput,
  fetcher: FetchLike = fetch,
): Promise<ArtexTaskResult> {
  const baseUrl = normalizeBaseUrl(options.baseUrl);
  const timeoutMs = options.timeoutMs ?? 15_000;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 120_000) {
    throw new Error('ARTEX API timeout must be between 1 and 120000 milliseconds.');
  }

  const validation = await validateTarget(input.targetUrl, input.scope, input.resolver);
  if (!validation.allowed) {
    throw new Error(`ARTEX target rejected by local scope/network validation: ${validation.reason}`);
  }
  const target = new URL(validation.url);
  const targetHost = validation.hostname;
  const targetPort = target.port ? Number(target.port) : target.protocol === 'https:' ? 443 : 80;
  const scopeKind = 'subdomain' as const;
  const timeoutSeconds = input.timeoutSeconds ?? 3600;
  if (!Number.isInteger(timeoutSeconds) || timeoutSeconds < 60 || timeoutSeconds > 86_400) {
    throw new Error('ARTEX task timeout must be between 60 and 86400 seconds.');
  }

  let token = options.token?.trim() ?? '';
  if (!token) {
    const username = options.username?.trim() || 'ARTEX';
    const password = options.password ?? '';
    if (!password) {
      throw new Error('ARTEX authentication requires ARTEX_TOKEN or ARTEX_PASSWORD.');
    }

    const loginResponse = await fetcher(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      redirect: 'error',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username, password }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const loginPayload = await readJsonResponse(loginResponse);
    if (!isRecord(loginPayload) || typeof loginPayload.token !== 'string' || !loginPayload.token) {
      throw new Error('ARTEX login response did not contain a session token.');
    }
    token = loginPayload.token;
  }

  if (token.length > 8192 || /[\r\n\u0000]/u.test(token)) {
    throw new Error('ARTEX session token is invalid or exceeds the 8 KB safety limit.');
  }

  const authHeaders = {
    authorization: `Bearer ${token}`,
    'content-type': 'application/json',
  };

  const localFindings = input.report.findings
    .slice(0, 20)
    .map(finding => {
      const ruleId = /^[a-z0-9-]{1,64}$/u.test(finding.id) ? finding.id : 'observation';
      const severity = ['info', 'low', 'medium', 'high'].includes(finding.severity)
        ? finding.severity
        : 'info';
      return `- ${ruleId} [${severity}]`;
    });


  const goal = [
    `Perform an authorized, non-destructive web/API security assessment of ${target.origin}.`,
    `The operator-approved target host is ${targetHost} on port ${targetPort}. Test only this exact host and port; do not probe child subdomains, sibling domains, alternate ports, unrelated IPs, or other organizations, even if the egress layer can technically reach them.`,
    'Do not perform denial-of-service, destructive state changes, credential stuffing, brute force, or data exfiltration. Prefer non-destructive verification and require approval for actions that may affect data or availability.',
    'Report reproducible evidence, confidence, impact, and remediation. Distinguish verified vulnerabilities from hypotheses and configuration observations.',
    '',
    `Local discovery summary: ${input.report.summary.pagesVisited} pages, ${input.report.summary.endpointReferences} endpoint references, ${input.report.summary.observations} deterministic observations, ${input.report.summary.aiHypotheses} unverified AI hypotheses.`,
    'Local observations:',
    ...(localFindings.length > 0 ? localFindings : ['- No deterministic observations were recorded.']),
    `Passive parameter inventory: ${input.report.summary.parameterNames} distinct names; parameter names and values are not forwarded to ARTEX.`,
    'Local endpoint paths and query strings are intentionally omitted from this external task payload to avoid forwarding user-controlled URL content or sensitive query data. Discover endpoints directly within the approved target scope.',
  ].join('\n');

  const taskPayload = {
    name: `Blackbox: ${targetHost}`,
    description: `Authorized blackbox web/API assessment of ${target.origin}`,
    goal,
    timeout_seconds: timeoutSeconds,
    plan_heartbeat_seconds: 600,
    coverage_enabled: true,
    task_mode: 'coverage',
    coverage_profile: 'web_api',
    target_gate: true,
    turbo: false,
    seed_first_intent: false,

  };

  const createResponse = await fetcher(`${baseUrl}/api/tasks`, {
    method: 'POST',
    redirect: 'error',
    headers: authHeaders,
    body: JSON.stringify(taskPayload),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const taskPayloadResponse = await readJsonResponse(createResponse);
  if (!isRecord(taskPayloadResponse) || (typeof taskPayloadResponse.id !== 'string' && typeof taskPayloadResponse.id !== 'number')) {
    throw new Error('ARTEX task creation response did not contain a task ID.');
  }
  const taskId = String(taskPayloadResponse.id);
  if (!/^\d+$/u.test(taskId)) {
    throw new Error('ARTEX returned an invalid task ID.');
  }

  const scopeResponse = await fetcher(`${baseUrl}/api/tasks/${encodeURIComponent(taskId)}/scope`, {
    method: 'POST',
    redirect: 'error',
    headers: authHeaders,
    body: JSON.stringify({
      kind: scopeKind,
      value: targetHost,
      reason: 'Operator-confirmed target scope for the authorized blackbox assessment.',
    }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const scopePayload = await readJsonResponse(scopeResponse);
  if (!isRecord(scopePayload) || scopePayload.approved_by_operator !== true || typeof scopePayload.id !== 'number') {
    throw new Error(`ARTEX task ${taskId} was created, but operator scope approval could not be verified. Review or pause the task in ARTEX before proceeding.`);
  }

  return {
    taskId,
    scopeId: scopePayload.id,
    scopeKind,
    targetHost,
    turbo: false,
    targetGate: true,
    tasksUrl: `${baseUrl}/function/tasks`,
  };
}
