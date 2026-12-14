#!/usr/bin/env node

import { mkdir, readFile, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';

import { runBlackboxAssessment } from './assessment.js';
import { validateTargetUrl, type BlackboxScope } from './scope.js';
import { createOpenAiCompatibleTriage } from './ai-triage.js';

interface CliOptions {
  readonly url: string;
  readonly scopePath: string;
  readonly outputPath: string;
  readonly maxPages: number;
  readonly maxDepth: number;
  readonly timeoutMs: number;
  readonly maxResponseBytes: number;
  readonly probeOptions: boolean;
  readonly aiTriage: boolean;
  readonly discoverSitemaps: boolean;
  readonly headersFile?: string;
}

function printHelp(): void {
  process.stdout.write(`Shannon Blackbox (experimental)

Usage:
  node apps/worker/dist/blackbox/cli.js --url <url> --scope <scope.json> [options]

Required:
  --url <url>                  Starting URL
  --scope <path>               JSON file containing explicit allowedHosts/allowedPorts
  --headers-file <path>        Optional private JSON file with approved auth headers (HTTPS only)
  --confirm-authorized         Confirm you own the target or have written permission

Options:
  --out <path>                 New output directory (must not already exist; default: ./blackbox-results)
  --max-pages <number>         Maximum pages to fetch (default: 25, max: 100)
  --max-depth <number>         Maximum link depth (default: 2, max: 5)
  --timeout-ms <number>        Total deadline per request including redirects (default: 10000)
  --max-response-bytes <n>     Maximum response body bytes (default: 1000000)
  --probe-options              Send low-impact OPTIONS requests to inventory advertised methods
  --discover-sitemaps          Read robots.txt and in-scope sitemap URLs for extra discovery
  --ai-triage                  Use an OpenAI-compatible model to generate unverified triage hypotheses
  --help                       Show this help

Only use against assets you own or are explicitly authorized to assess.
The current version performs bounded scope-aware discovery, passive security checks, and optional AI triage; it does not verify or exploit vulnerabilities.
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
  let aiTriage = false;
  let discoverSitemaps = false;
  const allowed = new Set([
    '--url', '--scope', '--out', '--max-pages', '--max-depth',
    '--timeout-ms', '--max-response-bytes', '--headers-file',
  ]);
  const booleanFlags = new Set(['--probe-options', '--ai-triage', '--discover-sitemaps']);
  const authorizationFlag = '--confirm-authorized';
  let authorized = false;

  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (flag && booleanFlags.has(flag)) {
      if (flag === '--probe-options') {
        if (probeOptions) throw new Error('Option --probe-options was supplied more than once');
        probeOptions = true;
      } else if (flag === '--ai-triage') {
        if (aiTriage) throw new Error('Option --ai-triage was supplied more than once');
        aiTriage = true;
      } else {
        if (discoverSitemaps) throw new Error('Option --discover-sitemaps was supplied more than once');
        discoverSitemaps = true;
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

  return {
    url,
    scopePath: path.resolve(scopePath),
    outputPath: path.resolve(values.get('--out') ?? './blackbox-results'),
    maxPages: parsePositiveInteger(values.get('--max-pages'), 25, '--max-pages'),
    maxDepth: parseNonNegativeInteger(values.get('--max-depth'), 2, '--max-depth'),
    timeoutMs: parsePositiveInteger(values.get('--timeout-ms'), 10_000, '--timeout-ms'),
    maxResponseBytes: parsePositiveInteger(
      values.get('--max-response-bytes'),
      1_000_000,
      '--max-response-bytes',
    ),
    probeOptions,
    aiTriage,
    discoverSitemaps,
    ...(values.get('--headers-file') !== undefined && {
      headersFile: path.resolve(values.get('--headers-file')!),
    }),
  };
}

async function main(): Promise<void> {
  const options = parseOptions(process.argv.slice(2));
  if (options === null) {
    printHelp();
    return;
  }

  const rawScope: unknown = JSON.parse(await readFile(options.scopePath, 'utf8'));
  if (rawScope === null || typeof rawScope !== 'object' || Array.isArray(rawScope)) {
    throw new Error('Scope file must contain a JSON object.');
  }

  const scope = rawScope as BlackboxScope;
  let authHeaders: Record<string, string> | undefined;
  if (options.headersFile) {
    const headerStats = await stat(options.headersFile);
    if (!headerStats.isFile() || headerStats.size > 16_384) {
      throw new Error('Headers file must be a regular file no larger than 16 KB.');
    }
    if (process.platform !== 'win32' && (headerStats.mode & 0o077) !== 0) {
      throw new Error('Headers file permissions are too broad; run chmod 600 on the file.');
    }
    const parsedHeaders: unknown = JSON.parse(await readFile(options.headersFile, 'utf8'));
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
  const scopeDecision = validateTargetUrl(options.url, scope);
  if (!scopeDecision.allowed) {
    throw new Error(`Target rejected by scope policy: ${scopeDecision.code}`);
  }
  await mkdir(path.dirname(options.outputPath), { recursive: true });
  await mkdir(options.outputPath, { mode: 0o700 });
  const aiTriageProvider = options.aiTriage
    ? createOpenAiCompatibleTriage({
        apiKey: process.env.OPENAI_API_KEY ?? '',
        model: process.env.OPENAI_MODEL ?? '',
        ...(process.env.OPENAI_BASE_URL !== undefined && {
          baseUrl: process.env.OPENAI_BASE_URL,
        }),
      })
    : undefined;
  const result = await runBlackboxAssessment(options.url, scope, {
    maxPages: options.maxPages,
    maxDepth: options.maxDepth,
    timeoutMs: options.timeoutMs,
    maxResponseBytes: options.maxResponseBytes,
    probeOptions: options.probeOptions,
    discoverSitemaps: options.discoverSitemaps,
    ...(authHeaders !== undefined && { headers: authHeaders }),
    ...(aiTriageProvider !== undefined && { aiTriageProvider }),
  });

  await Promise.all([
    writeFile(path.join(options.outputPath, 'report.json'), JSON.stringify(result.report, null, 2) + '\n', {
      encoding: 'utf8',
      mode: 0o600,
    }),
    writeFile(path.join(options.outputPath, 'report.md'), result.markdown, {
      encoding: 'utf8',
      mode: 0o600,
    }),
    writeFile(path.join(options.outputPath, 'report.sarif'), JSON.stringify(result.sarif, null, 2) + '\n', {
      encoding: 'utf8',
      mode: 0o600,
    }),
  ]);

  process.stdout.write(`Assessment complete. Pages: ${result.report.summary.pagesVisited}; observations: ${result.report.summary.observations}; endpoint references: ${result.report.summary.endpointReferences}; sitemap URLs: ${result.report.summary.sitemapDiscovered}; robots hints: ${result.report.summary.robotsHints}; AI hypotheses: ${result.report.summary.aiHypotheses}; request failures: ${result.report.summary.requestFailures}.\n`);
  process.stdout.write(`Reports written to: ${options.outputPath}\n`);
  if (result.aiTriageError) {
    process.stderr.write(`AI triage failed; deterministic reports were preserved: ${result.aiTriageError}\n`);
  }
  if (result.report.summary.requestFailures > 0) process.exitCode = 2;
  else if (result.aiTriageError) process.exitCode = 3;
}

main().catch(error => {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(`Blackbox assessment failed: ${message}\n`);
  process.exitCode = 1;
});
