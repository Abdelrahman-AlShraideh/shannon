import { redactUrl } from './report.js';
import { safeHttpRequest, SafeHttpError, isPotentiallyStateChangingUrl, type SafeHttpCookie, type SafeHttpMethod } from './safe-http-client.js';
import { validateTargetUrl, type BlackboxScope } from './scope.js';
import type { SafeRequest } from './crawler.js';

export interface SafeTransactionAuthContext {
  /** Exact origin whose credentials may be used. */
  readonly origin: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly cookies?: readonly SafeHttpCookie[];
}

export interface SafeTransactionStep {
  readonly id: string;
  readonly url: string;
  readonly method?: SafeHttpMethod;
  readonly context?: string;
  /** Defaults to any 2xx/3xx status. */
  readonly expectedStatusCodes?: readonly number[];
}

export interface SafeTransactionScenario {
  readonly id: string;
  readonly steps: readonly SafeTransactionStep[];
}

export interface SafeDifferentialAuthorizationCheck {
  readonly id: string;
  /** URL of a record owned by the designated owner test identity. */
  readonly url: string;
  readonly ownerContext: string;
  readonly otherContext: string;
  readonly method?: 'GET' | 'HEAD';
  readonly ownerExpectedStatusCodes?: readonly number[];
  readonly otherDeniedStatusCodes?: readonly number[];
}

export interface SafeAutomaticAuthorizationDiscovery {
  readonly id: string;
  /** GET collection URL containing only records created for the owner test account. */
  readonly collectionUrl: string;
  readonly ownerContext: string;
  readonly otherContext: string;
  /** JSON Pointer to the collection array (use an empty string when the body is an array). */
  readonly recordsPointer: string;
  /** Simple property name containing each record identifier. */
  readonly idField: string;
  /** Same-origin read endpoint template with exactly one {id} placeholder. */
  readonly itemUrlTemplate: string;
  readonly maxRecords?: number;
}

export interface SafeTransactionSuite {
  readonly scenarios: readonly SafeTransactionScenario[];
  readonly authorizationChecks?: readonly SafeDifferentialAuthorizationCheck[];
  readonly authorizationDiscoveries?: readonly SafeAutomaticAuthorizationDiscovery[];
  readonly contexts?: Readonly<Record<string, SafeTransactionAuthContext>>;
}

export interface SafeTransactionStepResult {
  readonly id: string;
  readonly url: string;
  readonly method: SafeHttpMethod;
  readonly statusCode?: number;
  readonly expected: boolean;
  readonly errorCode?: string;
}

export interface SafeTransactionScenarioResult {
  readonly id: string;
  readonly status: 'passed' | 'needs-review';
  readonly steps: readonly SafeTransactionStepResult[];
}

export interface SafeDifferentialAuthorizationResult {
  readonly id: string;
  readonly url: string;
  readonly status: 'passed' | 'needs-review';
  readonly ownerStatusCode?: number;
  readonly otherStatusCode?: number;
  readonly ownerErrorCode?: string;
  readonly otherErrorCode?: string;
}

export interface SafeAutomaticAuthorizationDiscoveryResult {
  readonly id: string;
  readonly collectionUrl: string;
  readonly status: 'passed' | 'needs-review';
  readonly recordsDiscovered: number;
  readonly recordsTested: number;
  readonly otherIdentityAccessible: number;
  readonly errorCode?: string;
}

export interface SafeTransactionSuiteResult {
  readonly startedAt: string;
  readonly durationMs: number;
  readonly status: 'passed' | 'needs-review';
  readonly scenarios: readonly SafeTransactionScenarioResult[];
  readonly authorizationChecks: readonly SafeDifferentialAuthorizationResult[];
  readonly authorizationDiscoveries: readonly SafeAutomaticAuthorizationDiscoveryResult[];
}

export interface SafeTransactionOptions {
  readonly timeoutMs?: number;
  readonly maxDurationMs?: number;
  readonly minRequestIntervalMs?: number;
  readonly maxResponseBytes?: number;
  readonly signal?: AbortSignal;
}

const MAX_SCENARIOS = 20;
const MAX_STEPS = 100;
const MAX_AUTHORIZATION_CHECKS = 50;
const MAX_AUTHORIZATION_DISCOVERIES = 20;
const MAX_RECORDS_PER_DISCOVERY = 20;
const MAX_DURATION_MS = 120_000;

function validIdentifier(value: string): boolean {
  return value.length > 0 && value.length <= 80 && /^[a-z0-9][a-z0-9._-]*$/iu.test(value);
}

function validateSuite(suite: SafeTransactionSuite): void {
  if (!suite || typeof suite !== 'object' || Array.isArray(suite)) throw new Error('Transaction suite must be a JSON object.');
  const authorizationChecks = suite.authorizationChecks ?? [];
  const authorizationDiscoveries = suite.authorizationDiscoveries ?? [];
  if (!Array.isArray(suite.scenarios) || suite.scenarios.length > MAX_SCENARIOS ||
      !Array.isArray(authorizationChecks) || authorizationChecks.length > MAX_AUTHORIZATION_CHECKS ||
      !Array.isArray(authorizationDiscoveries) || authorizationDiscoveries.length > MAX_AUTHORIZATION_DISCOVERIES ||
      (suite.scenarios.length === 0 && authorizationChecks.length === 0 && authorizationDiscoveries.length === 0)) {
    throw new Error('Transaction suite must contain 1 to 20 scenarios or authorization checks within configured limits.');
  }
  const contextEntries = Object.entries(suite.contexts ?? {});
  if (contextEntries.length > 20) throw new Error('Transaction suite exceeds 20 authentication contexts.');
  const contextNames = new Set(contextEntries.map(([name]) => name));
  const checkIds = new Set<string>();
  for (const check of authorizationChecks) {
    if (!check || typeof check !== 'object' || typeof check.id !== 'string' || !validIdentifier(check.id) || checkIds.has(check.id) ||
        typeof check.url !== 'string' || check.url.length === 0 || check.url.length > 4096 ||
        typeof check.ownerContext !== 'string' || typeof check.otherContext !== 'string' ||
        !validIdentifier(check.ownerContext) || !validIdentifier(check.otherContext) ||
        check.ownerContext === check.otherContext || !contextNames.has(check.ownerContext) || !contextNames.has(check.otherContext) ||
        (check.method !== undefined && !['GET', 'HEAD'].includes(check.method)) ||
        (check.ownerExpectedStatusCodes !== undefined && (!Array.isArray(check.ownerExpectedStatusCodes) || check.ownerExpectedStatusCodes.length === 0 || check.ownerExpectedStatusCodes.length > 20 || check.ownerExpectedStatusCodes.some((status: unknown) => typeof status !== 'number' || !Number.isInteger(status) || status < 100 || status > 599))) ||
        (check.otherDeniedStatusCodes !== undefined && (!Array.isArray(check.otherDeniedStatusCodes) || check.otherDeniedStatusCodes.length === 0 || check.otherDeniedStatusCodes.length > 20 || check.otherDeniedStatusCodes.some((status: unknown) => typeof status !== 'number' || !Number.isInteger(status) || status < 100 || status > 599)))) {
      throw new Error('Transaction suite contains an invalid differential authorization check.');
    }
    checkIds.add(check.id);
  }
  const discoveryIds = new Set<string>();
  for (const discovery of authorizationDiscoveries) {
    if (!discovery || typeof discovery !== 'object' || typeof discovery.id !== 'string' || !validIdentifier(discovery.id) || discoveryIds.has(discovery.id) ||
        typeof discovery.collectionUrl !== 'string' || discovery.collectionUrl.length === 0 || discovery.collectionUrl.length > 4096 ||
        typeof discovery.ownerContext !== 'string' || typeof discovery.otherContext !== 'string' ||
        !validIdentifier(discovery.ownerContext) || !validIdentifier(discovery.otherContext) ||
        discovery.ownerContext === discovery.otherContext || !contextNames.has(discovery.ownerContext) || !contextNames.has(discovery.otherContext) ||
        typeof discovery.recordsPointer !== 'string' || discovery.recordsPointer.length > 512 ||
        (discovery.recordsPointer !== '' && !discovery.recordsPointer.startsWith('/')) ||
        typeof discovery.idField !== 'string' || !/^[a-z0-9_.-]{1,80}$/iu.test(discovery.idField) ||
        typeof discovery.itemUrlTemplate !== 'string' || discovery.itemUrlTemplate.length > 4096 ||
        (discovery.itemUrlTemplate.match(/\{id\}/gu)?.length ?? 0) !== 1 ||
        (discovery.maxRecords !== undefined && (!Number.isInteger(discovery.maxRecords) || discovery.maxRecords < 1 || discovery.maxRecords > MAX_RECORDS_PER_DISCOVERY))) {
      throw new Error('Transaction suite contains an invalid automatic authorization discovery.');
    }
    discoveryIds.add(discovery.id);
  }
  let stepCount = 0;
  const scenarioIds = new Set<string>();
  for (const scenario of suite.scenarios) {
    if (!validIdentifier(scenario.id) || scenarioIds.has(scenario.id) ||
        !Array.isArray(scenario.steps) || scenario.steps.length === 0) {
      throw new Error('Transaction suite contains an invalid scenario.');
    }
    scenarioIds.add(scenario.id);
    stepCount += scenario.steps.length;
    if (stepCount > MAX_STEPS) throw new Error('Transaction suite exceeds 100 steps.');
    const stepIds = new Set<string>();
    for (const step of scenario.steps) {
      if (!validIdentifier(step.id) || stepIds.has(step.id) ||
          typeof step.url !== 'string' || step.url.length === 0 || step.url.length > 4096 ||
          (step.method !== undefined && !['GET', 'HEAD', 'OPTIONS'].includes(step.method)) ||
          (step.context !== undefined && !contextNames.has(step.context)) ||
          (step.expectedStatusCodes !== undefined &&
            (!Array.isArray(step.expectedStatusCodes) || step.expectedStatusCodes.length > 20 ||
              step.expectedStatusCodes.some((status: unknown) => typeof status !== 'number' || !Number.isInteger(status) || status < 100 || status > 599)))) {
        throw new Error('Transaction suite contains an invalid step.');
      }
      stepIds.add(step.id);
    }
  }

  for (const [name, context] of contextEntries) {
    if (!validIdentifier(name) || typeof context.origin !== 'string') {
      throw new Error('Transaction suite contains an invalid authentication context.');
    }
    let origin: URL;
    try { origin = new URL(context.origin); } catch { throw new Error('Transaction authentication context origin is invalid.'); }
    if ((origin.protocol !== 'https:' && origin.protocol !== 'http:') ||
        origin.origin !== context.origin || origin.username !== '' || origin.password !== '') {
      throw new Error('Transaction authentication context origin must be an exact HTTP(S) origin.');
    }
    if (Object.keys(context.headers ?? {}).length > 6 || (context.cookies?.length ?? 0) > 1000) {
      throw new Error('Transaction authentication context exceeds credential limits.');
    }
    const hasCredentials = Object.keys(context.headers ?? {}).length > 0 || (context.cookies?.length ?? 0) > 0;
    if (hasCredentials && origin.protocol !== 'https:') {
      throw new Error('Transaction authentication contexts require HTTPS.');
    }
  }
}

/**
 * Execute explicitly authored read-only transaction sequences through the scope- and
 * network-validated HTTP client. Responses are inspected only for status; bodies and
 * credential values are never retained. Any mismatch is a review lead, not a finding.
 */
export async function runSafeTransactionSuite(
  suite: SafeTransactionSuite,
  scope: BlackboxScope,
  options: SafeTransactionOptions = {},
  request: SafeRequest = safeHttpRequest,
): Promise<SafeTransactionSuiteResult> {
  validateSuite(suite);
  const timeoutMs = options.timeoutMs ?? 10_000;
  const maxDurationMs = options.maxDurationMs ?? MAX_DURATION_MS;
  const minRequestIntervalMs = options.minRequestIntervalMs ?? 1000;
  const maxResponseBytes = options.maxResponseBytes ?? 256_000;
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 120_000 ||
      !Number.isInteger(maxDurationMs) || maxDurationMs < 1 || maxDurationMs > MAX_DURATION_MS ||
      !Number.isInteger(minRequestIntervalMs) || minRequestIntervalMs < 0 || minRequestIntervalMs > 60_000 ||
      !Number.isInteger(maxResponseBytes) || maxResponseBytes < 1 || maxResponseBytes > 1_000_000) {
    throw new Error('Transaction suite limits are invalid.');
  }

  const started = Date.now();
  const startedAt = new Date(started).toISOString();
  const scenarioResults: SafeTransactionScenarioResult[] = [];
  const authorizationResults: SafeDifferentialAuthorizationResult[] = [];
  const authorizationDiscoveryResults: SafeAutomaticAuthorizationDiscoveryResult[] = [];
  for (const scenario of suite.scenarios) {
    const stepResults: SafeTransactionStepResult[] = [];
    let scenarioPassed = true;
    for (const step of scenario.steps) {
      const method = step.method ?? 'GET';
      let url: URL;
      try { url = new URL(step.url); } catch {
        throw new Error('Transaction step contains an invalid URL.');
      }
      if ((url.protocol !== 'https:' && url.protocol !== 'http:') ||
          url.username !== '' || url.password !== '' || isPotentiallyStateChangingUrl(url)) {
        stepResults.push({
          id: step.id,
          url: redactUrl(step.url),
          method,
          expected: false,
          errorCode: 'UNSAFE_TRANSACTION_URL',
        });
        scenarioPassed = false;
        break;
      }
      const context = step.context === undefined ? undefined : suite.contexts?.[step.context];
      if (context !== undefined && url.origin !== context.origin) {
        stepResults.push({
          id: step.id,
          url: redactUrl(step.url),
          method,
          expected: false,
          errorCode: 'AUTH_CONTEXT_ORIGIN_MISMATCH',
        });
        scenarioPassed = false;
        break;
      }
      const remaining = maxDurationMs - (Date.now() - started);
      if (remaining <= 0 || options.signal?.aborted) {
        stepResults.push({
          id: step.id,
          url: redactUrl(step.url),
          method,
          expected: false,
          errorCode: options.signal?.aborted ? 'CANCELLED' : 'TOTAL_BUDGET_EXCEEDED',
        });
        scenarioPassed = false;
        break;
      }

      try {
        const response = await request(url.href, scope, {
          method,
          timeoutMs: Math.min(timeoutMs, remaining),
          minRequestIntervalMs,
          maxResponseBytes,
          ...(options.signal !== undefined && { signal: options.signal }),
          ...(context?.headers !== undefined && { headers: context.headers }),
          ...(context?.cookies !== undefined && { cookies: context.cookies }),
        });
        const expected = step.expectedStatusCodes !== undefined
          ? step.expectedStatusCodes.includes(response.statusCode)
          : response.statusCode >= 200 && response.statusCode < 400;
        stepResults.push({
          id: step.id,
          url: redactUrl(response.url),
          method,
          statusCode: response.statusCode,
          expected,
        });
        if (!expected) {
          scenarioPassed = false;
          break;
        }
      } catch (error) {
        stepResults.push({
          id: step.id,
          url: redactUrl(step.url),
          method,
          expected: false,
          errorCode: error instanceof SafeHttpError ? error.code : 'REQUEST_FAILED',
        });
        scenarioPassed = false;
        break;
      }
    }
    scenarioResults.push({
      id: scenario.id,
      status: scenarioPassed ? 'passed' : 'needs-review',
      steps: stepResults,
    });
  }

  for (const discovery of suite.authorizationDiscoveries ?? []) {
    const ownerContext = suite.contexts?.[discovery.ownerContext];
    const otherContext = suite.contexts?.[discovery.otherContext];
    let collectionUrl: URL;
    try { collectionUrl = new URL(discovery.collectionUrl); } catch {
      authorizationDiscoveryResults.push({ id: discovery.id, collectionUrl: redactUrl(discovery.collectionUrl), status: 'needs-review', recordsDiscovered: 0, recordsTested: 0, otherIdentityAccessible: 0, errorCode: 'RECORD_DISCOVERY_FAILED' });
      continue;
    }
    if (!ownerContext || !otherContext || ownerContext.origin !== collectionUrl.origin || otherContext.origin !== collectionUrl.origin ||
        (collectionUrl.protocol !== 'https:' && collectionUrl.protocol !== 'http:') || collectionUrl.username || collectionUrl.password ||
        isPotentiallyStateChangingUrl(collectionUrl) || !validateTargetUrl(collectionUrl.href, scope).allowed) {
      authorizationDiscoveryResults.push({ id: discovery.id, collectionUrl: redactUrl(discovery.collectionUrl), status: 'needs-review', recordsDiscovered: 0, recordsTested: 0, otherIdentityAccessible: 0, errorCode: 'UNSAFE_RECORD_DISCOVERY_URL' });
      continue;
    }
    const maxRecords = discovery.maxRecords ?? 5;
    const remainingForCollection = maxDurationMs - (Date.now() - started);
    if (remainingForCollection <= 0 || options.signal?.aborted) {
      authorizationDiscoveryResults.push({ id: discovery.id, collectionUrl: redactUrl(collectionUrl.href), status: 'needs-review', recordsDiscovered: 0, recordsTested: 0, otherIdentityAccessible: 0, errorCode: options.signal?.aborted ? 'CANCELLED' : 'TOTAL_BUDGET_EXCEEDED' });
      break;
    }
    let collectionBody: unknown;
    try {
      const response = await request(collectionUrl.href, scope, {
        method: 'GET', timeoutMs: Math.min(timeoutMs, remainingForCollection), minRequestIntervalMs,
        maxResponseBytes: Math.min(maxResponseBytes, 1_000_000),
        ...(options.signal !== undefined && { signal: options.signal }),
        ...(ownerContext.headers !== undefined && { headers: ownerContext.headers }),
        ...(ownerContext.cookies !== undefined && { cookies: ownerContext.cookies }),
      });
      if (response.statusCode < 200 || response.statusCode >= 300) throw new Error('collection status');
      collectionBody = JSON.parse(response.body.toString('utf8')) as unknown;
    } catch {
      authorizationDiscoveryResults.push({ id: discovery.id, collectionUrl: redactUrl(collectionUrl.href), status: 'needs-review', recordsDiscovered: 0, recordsTested: 0, otherIdentityAccessible: 0, errorCode: options.signal?.aborted ? 'CANCELLED' : 'RECORD_DISCOVERY_FAILED' });
      continue;
    }
    let collection: unknown = collectionBody;
    try {
      for (const segment of discovery.recordsPointer === '' ? [] : discovery.recordsPointer.slice(1).split('/')) {
        const key = segment.replace(/~1/gu, '/').replace(/~0/gu, '~');
        if (Array.isArray(collection) && /^\d+$/u.test(key)) collection = collection[Number(key)];
        else if (collection !== null && typeof collection === 'object') collection = (collection as Record<string, unknown>)[key];
        else throw new Error('pointer');
      }
    } catch {
      authorizationDiscoveryResults.push({ id: discovery.id, collectionUrl: redactUrl(collectionUrl.href), status: 'needs-review', recordsDiscovered: 0, recordsTested: 0, otherIdentityAccessible: 0, errorCode: 'RECORD_DISCOVERY_FAILED' });
      continue;
    }
    if (!Array.isArray(collection)) {
      authorizationDiscoveryResults.push({ id: discovery.id, collectionUrl: redactUrl(collectionUrl.href), status: 'needs-review', recordsDiscovered: 0, recordsTested: 0, otherIdentityAccessible: 0, errorCode: 'RECORD_DISCOVERY_FAILED' });
      continue;
    }
    const identifiers = [...new Set(collection.flatMap((record: unknown) => {
      if (record === null || typeof record !== 'object' || Array.isArray(record)) return [];
      const value = (record as Record<string, unknown>)[discovery.idField];
      if (typeof value === 'string' && value.length > 0 && value.length <= 128 && !/[\u0000-\u001f\u007f]/u.test(value)) return [value];
      if (typeof value === 'number' && Number.isSafeInteger(value)) return [String(value)];
      return [];
    }))].slice(0, maxRecords);
    const itemUrlTemplate = discovery.itemUrlTemplate.replace('{id}', 'shannon-record-id');
    let templateUrl: URL;
    try { templateUrl = new URL(itemUrlTemplate); } catch {
      authorizationDiscoveryResults.push({ id: discovery.id, collectionUrl: redactUrl(collectionUrl.href), status: 'needs-review', recordsDiscovered: identifiers.length, recordsTested: 0, otherIdentityAccessible: 0, errorCode: 'INVALID_ITEM_URL_TEMPLATE' });
      continue;
    }
    if (templateUrl.origin !== collectionUrl.origin || !validateTargetUrl(templateUrl.href, scope).allowed || isPotentiallyStateChangingUrl(templateUrl)) {
      authorizationDiscoveryResults.push({ id: discovery.id, collectionUrl: redactUrl(collectionUrl.href), status: 'needs-review', recordsDiscovered: identifiers.length, recordsTested: 0, otherIdentityAccessible: 0, errorCode: 'UNSAFE_ITEM_URL_TEMPLATE' });
      continue;
    }
    let recordsTested = 0;
    let otherIdentityAccessible = 0;
    let reviewNeeded = identifiers.length === 0;
    let errorCode: string | undefined = identifiers.length === 0 ? 'NO_TEST_RECORDS_DISCOVERED' : undefined;
    for (const identifier of identifiers) {
      const remaining = maxDurationMs - (Date.now() - started);
      if (remaining <= 0 || options.signal?.aborted) { reviewNeeded = true; errorCode = options.signal?.aborted ? 'CANCELLED' : 'TOTAL_BUDGET_EXCEEDED'; break; }
      const itemUrl = new URL(discovery.itemUrlTemplate.replace('{id}', encodeURIComponent(identifier)));
      if (itemUrl.origin !== collectionUrl.origin || !validateTargetUrl(itemUrl.href, scope).allowed || isPotentiallyStateChangingUrl(itemUrl)) { reviewNeeded = true; errorCode = 'UNSAFE_ITEM_URL'; continue; }
      const fetchStatus = async (context: SafeTransactionAuthContext): Promise<number | undefined> => {
        const requestRemaining = maxDurationMs - (Date.now() - started);
        if (requestRemaining <= 0 || options.signal?.aborted) return undefined;
        try {
          const response = await request(itemUrl.href, scope, {
            method: 'GET', timeoutMs: Math.min(timeoutMs, requestRemaining), minRequestIntervalMs,
            maxResponseBytes: Math.min(maxResponseBytes, 64_000),
            ...(options.signal !== undefined && { signal: options.signal }),
            ...(context.headers !== undefined && { headers: context.headers }),
            ...(context.cookies !== undefined && { cookies: context.cookies }),
          });
          return response.statusCode;
        } catch { return undefined; }
      };
      const ownerStatus = await fetchStatus(ownerContext!);
      if (ownerStatus === undefined || ownerStatus < 200 || ownerStatus >= 300) { reviewNeeded = true; errorCode ??= 'OWNER_RECORD_CHECK_FAILED'; continue; }
      const otherStatus = await fetchStatus(otherContext!);
      recordsTested++;
      if (otherStatus === undefined) { reviewNeeded = true; errorCode ??= 'SECOND_IDENTITY_CHECK_FAILED'; continue; }
      if (![401, 403, 404].includes(otherStatus)) { otherIdentityAccessible++; reviewNeeded = true; }
    }
    if (recordsTested === 0 || reviewNeeded) errorCode ??= 'AUTHORIZATION_CHECK_NEEDS_REVIEW';
    authorizationDiscoveryResults.push({
      id: discovery.id, collectionUrl: redactUrl(collectionUrl.href),
      status: reviewNeeded ? 'needs-review' : 'passed',
      recordsDiscovered: identifiers.length, recordsTested, otherIdentityAccessible,
      ...(errorCode !== undefined && { errorCode }),
    });
  }

  for (const check of suite.authorizationChecks ?? []) {
    const method = check.method ?? 'GET';
    let checkUrl: URL;
    try { checkUrl = new URL(check.url); } catch { throw new Error('Authorization check contains an invalid URL.'); }
    if ((checkUrl.protocol !== 'https:' && checkUrl.protocol !== 'http:') || checkUrl.username || checkUrl.password || isPotentiallyStateChangingUrl(checkUrl)) {
      authorizationResults.push({ id: check.id, url: redactUrl(check.url), status: 'needs-review', ownerErrorCode: 'UNSAFE_TRANSACTION_URL' });
      continue;
    }
    const ownerContext = suite.contexts?.[check.ownerContext];
    const otherContext = suite.contexts?.[check.otherContext];
    if (!ownerContext || !otherContext || ownerContext.origin !== checkUrl.origin || otherContext.origin !== checkUrl.origin) {
      authorizationResults.push({ id: check.id, url: redactUrl(check.url), status: 'needs-review', ownerErrorCode: 'AUTH_CONTEXT_ORIGIN_MISMATCH' });
      continue;
    }
    const remaining = maxDurationMs - (Date.now() - started);
    if (remaining <= 0 || options.signal?.aborted) {
      authorizationResults.push({ id: check.id, url: redactUrl(check.url), status: 'needs-review', ownerErrorCode: options.signal?.aborted ? 'CANCELLED' : 'TOTAL_BUDGET_EXCEEDED' });
      break;
    }
    const send = async (context: SafeTransactionAuthContext): Promise<{ statusCode?: number; errorCode?: string }> => {
      const remainingNow = maxDurationMs - (Date.now() - started);
      if (options.signal?.aborted) return { errorCode: 'CANCELLED' };
      if (remainingNow <= 0) return { errorCode: 'TOTAL_BUDGET_EXCEEDED' };
      try {
        const response = await request(checkUrl.href, scope, {
          method,
          timeoutMs: Math.min(timeoutMs, remainingNow),
          minRequestIntervalMs,
          maxResponseBytes: Math.min(maxResponseBytes, 64_000),
          ...(options.signal !== undefined && { signal: options.signal }),
          ...(context.headers !== undefined && { headers: context.headers }),
          ...(context.cookies !== undefined && { cookies: context.cookies }),
        });
        return { statusCode: response.statusCode };
      } catch (error) {
        return { errorCode: error instanceof SafeHttpError ? error.code : 'REQUEST_FAILED' };
      }
    };
    const owner = await send(ownerContext);
    const other = options.signal?.aborted ? { errorCode: 'CANCELLED' } : await send(otherContext);
    const ownerExpected = owner.statusCode !== undefined && (check.ownerExpectedStatusCodes ?? [200, 201, 202, 203, 204, 206]).includes(owner.statusCode);
    const otherDenied = other.statusCode !== undefined && (check.otherDeniedStatusCodes ?? [401, 403, 404]).includes(other.statusCode);
    authorizationResults.push({
      id: check.id,
      url: redactUrl(checkUrl.href),
      status: ownerExpected && otherDenied ? 'passed' : 'needs-review',
      ...(owner.statusCode !== undefined && { ownerStatusCode: owner.statusCode }),
      ...(other.statusCode !== undefined && { otherStatusCode: other.statusCode }),
      ...(owner.errorCode !== undefined && { ownerErrorCode: owner.errorCode }),
      ...(other.errorCode !== undefined && { otherErrorCode: other.errorCode }),
    });
  }

  return {
    startedAt,
    durationMs: Date.now() - started,
    status: scenarioResults.every(scenario => scenario.status === 'passed') && authorizationResults.every(check => check.status === 'passed') && authorizationDiscoveryResults.every(check => check.status === 'passed') ? 'passed' : 'needs-review',
    scenarios: scenarioResults,
    authorizationChecks: authorizationResults,
    authorizationDiscoveries: authorizationDiscoveryResults,
  };
}
