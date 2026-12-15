#!/usr/bin/env node

import { randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { chmod, lstat, mkdir, open, rename, rm, type FileHandle } from 'node:fs/promises';
import type { SafeHttpCookie } from './safe-http-client.js';
import { createPlaywrightStorageStateForOrigin, loadPlaywrightStorageState, parsePlaywrightLocalStorageInventory, parsePlaywrightStorageState } from './playwright-storage-state.js';
import { discoverWithPlaywright } from './browser-discovery.js';
import path from 'node:path';

import { runBlackboxAssessment } from './assessment.js';
import { createBlackboxReport, renderMarkdownReport, renderSarifReport } from './report.js';
import { validateTargetUrl, type BlackboxScope } from './scope.js';
import { createOpenAiCompatibleTriage } from './ai-triage.js';
import { createArtexCoverageTask } from './artex-client.js';
import { loadFindingStore, setFindingDisposition, syncFindingStore, type FindingDisposition } from './findings-store.js';
import { runSafeTransactionSuite, type SafeTransactionSuite } from './transaction-tests.js';
import { createOpenAiCompatibleSecurityAgent } from './security-agent.js';
import { createCodexCliSecurityAgent, createCodexCliTriage } from './codex-cli-ai.js';

interface CliOptions {
  readonly url: string;
  readonly scopePath: string;
  readonly outputPath: string;
  readonly maxPages: number;
  readonly maxDepth: number;
  readonly timeoutMs: number;
  readonly maxDurationMs: number;
  readonly minRequestIntervalMs: number;
  readonly maxResponseBytes: number;
  readonly probeOptions: boolean;
  readonly probeReflections: boolean;
  readonly browserDiscovery: boolean;
  readonly aiTriage: boolean;
  readonly aiAgent: boolean;
  readonly aiProvider: 'openai-compatible' | 'codex-cli';
  readonly discoverSitemaps: boolean;
  readonly discoverScripts: boolean;
  readonly discoverOpenApi: boolean;
  readonly headersFile?: string;
  readonly storageStateFile?: string;
  readonly artexSubmit: boolean;
  readonly artexConfirmDomainEgress: boolean;
  readonly artexTimeoutSeconds: number;
  readonly findingsStorePath: string;
  readonly transactionsFile?: string;
}

async function hasRealDirectoryPath(directoryPath: string, allowMissing = false): Promise<boolean> {
  const absolutePath = path.resolve(directoryPath);
  const root = path.parse(absolutePath).root;
  let current = root;
  try {
    const rootInfo = await lstat(root);
    if (rootInfo.isSymbolicLink() || !rootInfo.isDirectory()) return false;
    for (const segment of path.relative(root, absolutePath).split(path.sep).filter(Boolean)) {
      current = path.join(current, segment);
      let info;
      try {
        info = await lstat(current);
      } catch (error) {
        if (allowMissing && typeof error === 'object' && error !== null && 'code' in error && error.code === 'ENOENT') return true;
        return false;
      }
      if (info.isSymbolicLink() || !info.isDirectory()) return false;
    }
    return true;
  } catch {
    return false;
  }
}

async function readBoundedRegularFile(
  filePath: string,
  maxBytes: number,
  label: string,
  requirePrivatePermissions = false,
): Promise<string> {
  if (!await hasRealDirectoryPath(path.dirname(filePath))) {
    throw new Error(`${label} parent path must contain only real directories.`);
  }
  if (process.platform === 'win32') {
    try {
      const linkInfo = await lstat(filePath);
      if (linkInfo.isSymbolicLink()) throw new Error('symlink');
    } catch {
      throw new Error(`${label} must be a regular, non-symlink file no larger than ${maxBytes} bytes.`);
    }
  }

  const flags = process.platform === 'win32'
    ? 'r'
    : constants.O_RDONLY | constants.O_NOFOLLOW;
  let handle: FileHandle;
  try {
    handle = await open(filePath, flags);
  } catch {
    throw new Error(`${label} must be a regular, non-symlink file no larger than ${maxBytes} bytes.`);
  }

  try {
    const metadata = await handle.stat();
    if (!metadata.isFile() || metadata.size > maxBytes) {
      throw new Error(`${label} must be a regular file no larger than ${maxBytes} bytes.`);
    }
    if (requirePrivatePermissions && process.platform !== 'win32' && (metadata.mode & 0o077) !== 0) {
      throw new Error(`${label} permissions are too broad; run chmod 600 on the file.`);
    }
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let position = 0;
    while (totalBytes <= maxBytes) {
      const buffer = Buffer.alloc(Math.min(64_000, maxBytes + 1 - totalBytes));
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, position);
      if (bytesRead === 0) break;
      totalBytes += bytesRead;
      position += bytesRead;
      if (totalBytes > maxBytes) {
        throw new Error(`${label} must be a regular file no larger than ${maxBytes} bytes.`);
      }
      chunks.push(buffer.subarray(0, bytesRead));
    }
    return Buffer.concat(chunks).toString('utf8');
  } finally {
    await handle.close();
  }
}

async function writeAtomicPrivateFile(filePath: string, content: string): Promise<void> {
  const temporaryPath = `${filePath}.${randomUUID()}.tmp`;
  let handle: FileHandle | undefined;
  try {
    handle = await open(temporaryPath, 'wx', 0o600);
    await handle.writeFile(content, 'utf8');
    await handle.sync();
    await handle.close();
    handle = undefined;
    await rename(temporaryPath, filePath);
  } catch {
    throw new Error('Unable to atomically write a private assessment report.');
  } finally {
    if (handle) await handle.close().catch(() => undefined);
    await rm(temporaryPath, { force: true }).catch(() => undefined);
  }
}

function printHelp(): void {
  process.stdout.write(`Shannon Blackbox (experimental)

Usage:
  node apps/worker/dist/blackbox/cli.js --url <url> --scope <scope.json> [options]
  node apps/worker/dist/blackbox/cli.js findings list --store <path>
  node apps/worker/dist/blackbox/cli.js findings set --store <path> --id <id> --status <status> --note <reason>

Required:
  --url <url>                  Starting URL
  --scope <path>               JSON file containing explicit allowedHosts/allowedPorts
  --headers-file <path>        Optional private JSON file with approved auth headers (HTTPS only)
  --storage-state-file <path>  Private Playwright state; replays target cookies/localStorage only
  --browser-discovery          Enable bounded same-origin browser discovery (requires storage state)
  --transactions-file <path>   Optional private JSON file with read-only transaction scenarios
  --confirm-authorized         Confirm you own the target or have written permission

Options:
  --out <path>                 Private report directory (default: ./blackbox-results)
  --max-pages <number>         Maximum pages to fetch (default: 25, max: 100)
  --max-depth <number>         Maximum link depth (default: 2, max: 5)
  --timeout-ms <number>        Maximum deadline per request including redirects (default: 10000)
  --max-duration-ms <number>   Total crawl deadline across all requests (default: 120000, max: 900000)
  --min-request-interval-ms <n> Minimum delay between network requests (default: 1000, min: 1000)
  --max-response-bytes <n>     Maximum response body bytes (default: 1000000)
  --probe-options              Send low-impact OPTIONS requests to inventory advertised methods
  --probe-reflections          Test discovered query inputs with inert, non-executing markers
  --discover-sitemaps          Read robots.txt and in-scope sitemap URLs for extra discovery
  --discover-scripts           Fetch up to 10 same-origin JS assets (256 KB each) for static API discovery
  --discover-openapi           Read up to 5 same-origin OpenAPI JSON documents (512 KB each) for endpoint inventory
  --ai-triage                  Use an OpenAI-compatible model to generate unverified triage hypotheses
  --ai-agent                   Let an AI planner select bounded safe checks, then triage their evidence
  --ai-provider <name>         AI backend: openai-compatible (default) or codex-cli (uses local Codex login)
  --artex-submit               Submit results to ARTEX for active coverage-mode testing
  --artex-confirm-domain-egress Acknowledge ARTEX suffix-based, all-port egress scope
  --artex-timeout-seconds <n>   ARTEX task timeout in seconds (default: 3600)
  --findings-store <path>       Persistent findings database (default: ./blackbox-findings.json)

Transaction suites allow only GET, HEAD, and OPTIONS. Optional differential authorization checks compare two designated test contexts using GET/HEAD only. Results contain status metadata, not response bodies.

Finding dispositions: observed, needs-review, confirmed, false-positive, accepted-risk
A non-observed disposition requires an analyst note.
  --help                       Show this help

Only use against assets you own or are explicitly authorized to assess.
The current version performs bounded discovery and low-impact checks. AI-planned checks do not execute exploits or confirm security impact.
`);
}

function parsePositiveInteger(value: string | undefined, fallback: number, name: string): number {
  if (value === undefined) return fallback;
  if (!/^\d+$/u.test(value)) throw new Error(`Invalid value for ${name}: ${value}`);
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    throw new Error(`Invalid value for ${name}: ${value}`);
  }
  return parsed;
}

function parseNonNegativeInteger(value: string | undefined, fallback: number, name: string): number {
  if (value === undefined) return fallback;
  if (!/^\d+$/u.test(value)) throw new Error(`Invalid value for ${name}: ${value}`);
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new Error(`Invalid value for ${name}: ${value}`);
  }
  return parsed;
}

function parseOptions(argv: readonly string[]): CliOptions | null {
  if (argv.includes('--help') || argv.includes('-h')) return null;

  const values = new Map<string, string>();
  let probeOptions = false;
  let probeReflections = false;
  let browserDiscovery = false;
  let aiTriage = false;
  let aiAgent = false;
  let discoverSitemaps = false;
  let discoverScripts = false;
  let discoverOpenApi = false;
  let artexSubmit = false;
  let artexConfirmDomainEgress = false;
  const allowed = new Set([
    '--url', '--scope', '--out', '--max-pages', '--max-depth',
    '--timeout-ms', '--max-duration-ms', '--min-request-interval-ms', '--max-response-bytes', '--headers-file', '--storage-state-file', '--transactions-file', '--artex-timeout-seconds', '--findings-store', '--ai-provider',
  ]);
  const booleanFlags = new Set(['--probe-options', '--probe-reflections', '--browser-discovery', '--ai-triage', '--ai-agent', '--discover-sitemaps', '--discover-scripts', '--discover-openapi', '--artex-submit', '--artex-confirm-domain-egress']);
  const authorizationFlag = '--confirm-authorized';
  let authorized = false;

  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (flag && booleanFlags.has(flag)) {
      if (flag === '--probe-options') {
        if (probeOptions) throw new Error('Option --probe-options was supplied more than once');
        probeOptions = true;
      } else if (flag === '--probe-reflections') {
        if (probeReflections) throw new Error('Option --probe-reflections was supplied more than once');
        probeReflections = true;
      } else if (flag === '--browser-discovery') {
        if (browserDiscovery) throw new Error('Option --browser-discovery was supplied more than once');
        browserDiscovery = true;
      } else if (flag === '--ai-triage') {
        if (aiTriage) throw new Error('Option --ai-triage was supplied more than once');
        aiTriage = true;
      } else if (flag === '--ai-agent') {
        if (aiAgent) throw new Error('Option --ai-agent was supplied more than once');
        aiAgent = true;
      } else if (flag === '--discover-sitemaps') {
        if (discoverSitemaps) throw new Error('Option --discover-sitemaps was supplied more than once');
        discoverSitemaps = true;
      } else if (flag === '--discover-scripts') {
        if (discoverScripts) throw new Error('Option --discover-scripts was supplied more than once');
        discoverScripts = true;
      } else if (flag === '--discover-openapi') {
        if (discoverOpenApi) throw new Error('Option --discover-openapi was supplied more than once');
        discoverOpenApi = true;
      } else if (flag === '--artex-submit') {
        if (artexSubmit) throw new Error('Option --artex-submit was supplied more than once');
        artexSubmit = true;
      } else {
        if (artexConfirmDomainEgress) throw new Error('Option --artex-confirm-domain-egress was supplied more than once');
        artexConfirmDomainEgress = true;
      }
      continue;
    }
    if (flag === authorizationFlag) {
      if (authorized) throw new Error('Option --confirm-authorized was supplied more than once');
      authorized = true;
      continue;
    }
    if (!flag || !allowed.has(flag)) throw new Error(`Unknown option: ${flag ?? ''}`);
    const value = argv[i + 1];
    if (!value || value.startsWith('--')) throw new Error(`Option ${flag} requires a value`);
    if (values.has(flag)) throw new Error(`Option ${flag} was supplied more than once`);
    values.set(flag, value);
    i++;
  }

  const url = values.get('--url');
  const scopePath = values.get('--scope');
  if (!url) throw new Error('--url is required');
  if (!scopePath) throw new Error('--scope is required');
  if (!authorized) throw new Error('You must pass --confirm-authorized after confirming you own the target or have written permission to test it.');

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(url);
  } catch {
    throw new Error('--url must be a valid absolute URL');
  }
  if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
    throw new Error('--url must use HTTP or HTTPS');
  }

  if (browserDiscovery && !values.has('--storage-state-file')) {
    throw new Error('--browser-discovery requires --storage-state-file.');
  }

  const aiProvider = values.get('--ai-provider') ?? 'openai-compatible';
  if (aiProvider !== 'openai-compatible' && aiProvider !== 'codex-cli') {
    throw new Error('--ai-provider must be openai-compatible or codex-cli.');
  }
  if (values.has('--ai-provider') && !aiTriage && !aiAgent) {
    throw new Error('--ai-provider requires --ai-agent or --ai-triage.');
  }

  if (artexSubmit && !artexConfirmDomainEgress) {
    throw new Error('--artex-submit requires --artex-confirm-domain-egress because ARTEX egress is suffix-based and not port-restricted.');
  }
  if (artexConfirmDomainEgress && !artexSubmit) {
    throw new Error('--artex-confirm-domain-egress is only valid together with --artex-submit.');
  }

  const maxDurationMs = parsePositiveInteger(values.get('--max-duration-ms'), 120_000, '--max-duration-ms');
  if (maxDurationMs > 900_000) throw new Error('Invalid value for --max-duration-ms: maximum is 900000');
  const minRequestIntervalMs = parsePositiveInteger(values.get('--min-request-interval-ms'), 1000, '--min-request-interval-ms');
  if (minRequestIntervalMs < 1000 || minRequestIntervalMs > 60_000) throw new Error('Invalid value for --min-request-interval-ms: minimum is 1000 and maximum is 60000');

  return {
    url,
    scopePath: path.resolve(scopePath),
    outputPath: path.resolve(values.get('--out') ?? './blackbox-results'),
    maxPages: parsePositiveInteger(values.get('--max-pages'), 25, '--max-pages'),
    maxDepth: parseNonNegativeInteger(values.get('--max-depth'), 2, '--max-depth'),
    timeoutMs: parsePositiveInteger(values.get('--timeout-ms'), 10_000, '--timeout-ms'),
    maxDurationMs,
    minRequestIntervalMs,
    maxResponseBytes: parsePositiveInteger(
      values.get('--max-response-bytes'),
      1_000_000,
      '--max-response-bytes',
    ),
    probeOptions,
    probeReflections,
    browserDiscovery,
    aiTriage,
    aiAgent,
    aiProvider: aiProvider as CliOptions['aiProvider'],
    discoverSitemaps,
    discoverScripts,
    discoverOpenApi,
    ...(values.get('--headers-file') !== undefined && {
      headersFile: path.resolve(values.get('--headers-file')!),
    }),
    ...(values.get('--storage-state-file') !== undefined && {
      storageStateFile: path.resolve(values.get('--storage-state-file')!),
    }),
    ...(values.get('--transactions-file') !== undefined && {
      transactionsFile: path.resolve(values.get('--transactions-file')!),
    }),
    artexSubmit,
    artexConfirmDomainEgress,
    artexTimeoutSeconds: parsePositiveInteger(values.get('--artex-timeout-seconds'), 3600, '--artex-timeout-seconds'),
    findingsStorePath: path.resolve(values.get('--findings-store') ?? './blackbox-findings.json'),
  };
}

async function handleFindingsCommand(args: readonly string[]): Promise<void> {
  const command = args[0];
  if (command !== 'list' && command !== 'set') throw new Error('Usage: findings <list|set> --store <path>');
  const allowed = new Set(['--store', '--id', '--status', '--note']);
  const values = new Map<string, string>();
  for (let index = 1; index < args.length; index++) {
    const flag = args[index];
    if (!flag || !allowed.has(flag)) throw new Error(`Unknown findings option: ${flag ?? ''}`);
    const value = args[index + 1];
    if (!value || value.startsWith('--')) throw new Error(`Option ${flag} requires a value`);
    if (values.has(flag)) throw new Error(`Option ${flag} was supplied more than once`);
    values.set(flag, value);
    index++;
  }
  const storePath = values.get('--store');
  if (!storePath) throw new Error('--store is required');
  if (command === 'list') {
    if (values.has('--id') || values.has('--status') || values.has('--note')) throw new Error('findings list accepts only --store');
    const store = await loadFindingStore(path.resolve(storePath));
    process.stdout.write(JSON.stringify(store, null, 2) + '\n');
    return;
  }
  const id = values.get('--id');
  const status = values.get('--status');
  if (!id || !status) throw new Error('findings set requires --id and --status');
  const note = values.get('--note') ?? '';
  const store = await setFindingDisposition(path.resolve(storePath), id, status as FindingDisposition, note);
  process.stdout.write(`Updated finding ${id} to ${status}.\n`);
  process.stdout.write(`Findings in store: ${store.findings.length}.\n`);
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  if (argv[0] === 'findings') {
    await handleFindingsCommand(argv.slice(1));
    return;
  }
  const options = parseOptions(argv);
  if (options === null) {
    printHelp();
    return;
  }

  const rawScope: unknown = JSON.parse(await readBoundedRegularFile(options.scopePath, 1_000_000, 'Scope file'));
  if (rawScope === null || typeof rawScope !== 'object' || Array.isArray(rawScope)) {
    throw new Error('Scope file must contain a JSON object.');
  }

  const scope = rawScope as BlackboxScope;
  const scopeDecision = validateTargetUrl(options.url, scope);
  if (!scopeDecision.allowed) {
    throw new Error(`Target rejected by scope policy: ${scopeDecision.code}`);
  }
  let authHeaders: Record<string, string> | undefined;
  if (options.headersFile) {
    const parsedHeaders: unknown = JSON.parse(
      await readBoundedRegularFile(options.headersFile, 16_384, 'Headers file', true),
    );
    if (
      parsedHeaders === null ||
      typeof parsedHeaders !== 'object' ||
      Array.isArray(parsedHeaders) ||
      Object.values(parsedHeaders).some(value => typeof value !== 'string')
    ) {
      throw new Error('Headers file must contain a JSON object with string values.');
    }
    authHeaders = parsedHeaders as Record<string, string>;
  }
  let cookies: SafeHttpCookie[] | undefined;
  let playwrightState: unknown;
  if (options.storageStateFile) {
    if (Object.keys(authHeaders ?? {}).some(name => name.toLowerCase() === 'cookie')) {
      throw new Error('Do not combine --storage-state-file with a Cookie header in --headers-file.');
    }
    playwrightState = await loadPlaywrightStorageState(options.storageStateFile);
    cookies = parsePlaywrightStorageState(playwrightState);
  }

  const transactionSuite: SafeTransactionSuite | undefined = options.transactionsFile === undefined
    ? undefined
    : JSON.parse(await readBoundedRegularFile(
        options.transactionsFile,
        512_000,
        'Transaction suite file',
        true,
      )) as SafeTransactionSuite;

  const outputParent = path.dirname(options.outputPath);
  if (!await hasRealDirectoryPath(outputParent, true)) {
    throw new Error('Report output parent path must contain only real directories.');
  }
  await mkdir(outputParent, { recursive: true, mode: 0o700 });
  if (!await hasRealDirectoryPath(outputParent)) {
    throw new Error('Report output parent path must contain only real directories.');
  }
  await mkdir(options.outputPath, { recursive: true, mode: 0o700 });
  if (!await hasRealDirectoryPath(options.outputPath)) {
    throw new Error('Report output path must contain only real directories.');
  }
  if (process.platform !== 'win32') await chmod(options.outputPath, 0o700);
  const codexCliOptions = {
    ...(process.env.CODEX_MODEL !== undefined && { model: process.env.CODEX_MODEL }),
  };
  const aiTriageProvider = options.aiTriage || options.aiAgent
    ? options.aiProvider === 'codex-cli'
      ? createCodexCliTriage(codexCliOptions)
      : createOpenAiCompatibleTriage({
          apiKey: process.env.OPENAI_API_KEY ?? '',
          model: process.env.OPENAI_MODEL ?? '',
          ...(process.env.OPENAI_BASE_URL !== undefined && {
            baseUrl: process.env.OPENAI_BASE_URL,
          }),
        })
    : undefined;
  const securityAgent = options.aiAgent
    ? options.aiProvider === 'codex-cli'
      ? createCodexCliSecurityAgent(codexCliOptions)
      : createOpenAiCompatibleSecurityAgent({
          apiKey: process.env.OPENAI_API_KEY ?? '',
          model: process.env.OPENAI_MODEL ?? '',
          ...(process.env.OPENAI_BASE_URL !== undefined && { baseUrl: process.env.OPENAI_BASE_URL }),
        })
    : undefined;
  let browserCrawl: import('./crawler.js').CrawlResult | undefined;
  let localStorageInventory: { readonly origin: string; readonly keyCount: number; readonly keys: readonly string[] } | undefined;
  if (options.browserDiscovery && options.storageStateFile && playwrightState !== undefined) {
    const origin = new URL(options.url).origin;
    const state = createPlaywrightStorageStateForOrigin(playwrightState, origin);
    localStorageInventory = parsePlaywrightLocalStorageInventory(playwrightState, origin);
    const isolatedStatePath = path.join(options.outputPath, `.browser-state-${randomUUID()}.json`);
    await writeAtomicPrivateFile(isolatedStatePath, JSON.stringify(state));
    try {
      browserCrawl = await discoverWithPlaywright(options.url, isolatedStatePath, {
        maxPages: options.maxPages,
        maxDepth: options.maxDepth,
        timeoutMs: options.timeoutMs,
        maxDurationMs: options.maxDurationMs,
        scope,
      });
    } finally {
      await rm(isolatedStatePath, { force: true }).catch(() => undefined);
    }
  }

  const result = await runBlackboxAssessment(options.url, scope, {
    ...(browserCrawl !== undefined && { browserCrawl }),
    ...(localStorageInventory !== undefined && { localStorageInventory }),
    maxPages: options.maxPages,
    maxDepth: options.maxDepth,
    timeoutMs: options.timeoutMs,
    maxDurationMs: options.maxDurationMs,
    minRequestIntervalMs: options.minRequestIntervalMs,
    maxResponseBytes: options.maxResponseBytes,
    probeOptions: options.probeOptions,
    probeReflections: options.probeReflections,
    ...(securityAgent !== undefined && { agent: securityAgent }),
    discoverSitemaps: options.discoverSitemaps,
    discoverScripts: options.discoverScripts,
    discoverOpenApi: options.discoverOpenApi,
    ...(authHeaders !== undefined && { headers: authHeaders }),
    ...(cookies !== undefined && { cookies }),
    ...(aiTriageProvider !== undefined && { aiTriageProvider }),
  });

  const transactionResults = transactionSuite === undefined
    ? undefined
    : await runSafeTransactionSuite(transactionSuite, scope, {
        timeoutMs: Math.min(options.timeoutMs, 120_000),
        maxDurationMs: Math.min(options.maxDurationMs, 120_000),
        minRequestIntervalMs: options.minRequestIntervalMs,
        maxResponseBytes: Math.min(options.maxResponseBytes, 256_000),
      });

  const completeReport = createBlackboxReport(
    result.crawl,
    result.report.generatedAt,
    result.aiTriage,
    result.aiTriageError,
    localStorageInventory,
    transactionResults,
  );
  const completeMarkdown = renderMarkdownReport(completeReport);
  const completeSarif = renderSarifReport(completeReport);

  await Promise.all([
    writeAtomicPrivateFile(path.join(options.outputPath, 'report.json'), JSON.stringify(completeReport, null, 2) + '\n'),
    writeAtomicPrivateFile(path.join(options.outputPath, 'report.md'), completeMarkdown),
    writeAtomicPrivateFile(path.join(options.outputPath, 'report.sarif'), JSON.stringify(completeSarif, null, 2) + '\n'),
  ]);

  if (transactionResults !== undefined) {
    await writeAtomicPrivateFile(
      path.join(options.outputPath, 'transactions.json'),
      JSON.stringify(transactionResults, null, 2) + '\n',
    );
    process.stdout.write(`Read-only transaction suite: ${transactionResults.status} (${transactionResults.scenarios.length} scenarios).\n`);
  }

  if (options.artexSubmit) {
    try {
      const artexResult = await createArtexCoverageTask({
        baseUrl: process.env.ARTEX_BASE_URL ?? '',
        ...(process.env.ARTEX_TOKEN !== undefined && { token: process.env.ARTEX_TOKEN }),
        ...(process.env.ARTEX_USERNAME !== undefined && { username: process.env.ARTEX_USERNAME }),
        ...(process.env.ARTEX_PASSWORD !== undefined && { password: process.env.ARTEX_PASSWORD }),
      }, {
        targetUrl: scopeDecision.normalizedUrl,
        scope,
        report: completeReport,
        timeoutSeconds: options.artexTimeoutSeconds,
      });
      process.stdout.write(`ARTEX task created: #${artexResult.taskId} (scope ${artexResult.scopeKind} ${artexResult.targetHost}, operator-approved row #${artexResult.scopeId}).\n`);
      process.stdout.write(`ARTEX tasks: ${artexResult.tasksUrl}\n`);
    } catch (error) {
      process.stderr.write('ARTEX submission failed; local reports were preserved. Check ARTEX configuration and service logs.\n');
      process.exitCode = 4;
    }
  }

  try {
    const sync = await syncFindingStore(options.findingsStorePath, completeReport);
    process.stdout.write(`Finding store: ${options.findingsStorePath} (added ${sync.added}, refreshed ${sync.refreshed}, retained ${sync.retained}).\n`);
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown finding-store error.';
    process.stderr.write(`Finding store update failed; reports were preserved: ${message}\n`);
    if (process.exitCode === undefined) process.exitCode = 5;
  }

  process.stdout.write(`Assessment complete. Pages: ${result.report.summary.pagesVisited}; observations: ${result.report.summary.observations}; endpoint references: ${result.report.summary.endpointReferences}; parameter names: ${result.report.summary.parameterNames}; sitemap URLs: ${result.report.summary.sitemapDiscovered}; robots hints: ${result.report.summary.robotsHints}; AI hypotheses: ${result.report.summary.aiHypotheses}; request failures: ${result.report.summary.requestFailures}.\n`);
  process.stdout.write(`Reports written to: ${options.outputPath}\n`);
  if (result.aiTriageError) {
    process.stderr.write(`AI triage failed; deterministic reports were preserved: ${result.aiTriageError}\n`);
  }
  if (process.exitCode === undefined && result.report.summary.requestFailures > 0) process.exitCode = 2;
  else if (process.exitCode === undefined && result.aiTriageError) process.exitCode = 3;
}

main().catch(error => {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(`Blackbox assessment failed: ${message}\n`);
  process.exitCode = 1;
});
