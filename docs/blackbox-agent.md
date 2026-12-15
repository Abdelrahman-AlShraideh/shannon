# Experimental Blackbox Agent Building Blocks

This document describes the experimental Blackbox safety and reconnaissance modules in this fork. They are available through a standalone CLI and as an opt-in durable activity inside Shannon's Temporal workflow.

## Safety model

Every active HTTP request must pass all of the following checks:

1. The URL uses HTTP or HTTPS and contains no embedded credentials.
2. The hostname is explicitly present in `allowedHosts`; wildcard and suffix matching are not supported.
3. The port is explicitly allowed and not excluded.
4. The path does not match an excluded path prefix. Exclusion checks normalize encoded separators, repeated decoding layers, backslashes, dot segments, case variants, and common path-parameter suffixes; malformed or excessively encoded paths fail closed.
5. DNS resolution returns only public IP addresses. Mixed public/private answers are rejected.
6. The HTTP transport pins the connection to an address returned by validation, preventing a second DNS lookup from silently changing the destination.
7. Redirects are handled manually. Each destination is checked against the same scope and DNS policy before another request is sent.

The HTTP client currently allows only GET, HEAD, and OPTIONS, caps response bytes, rejects compressed response bodies, verifies TLS certificates, and supports an abortable total deadline.

## Scope example

```ts
import type { BlackboxScope } from '../src/blackbox/index.js';

const scope: BlackboxScope = {
  allowedHosts: ['staging.example.com', 'api.staging.example.com'],
  excludedHosts: [],
  allowedPorts: [443],
  allowedPaths: ['/api/v1/status-lists'],
  excludedPorts: [],
  excludedPaths: ['/logout', '/admin/delete'],
};
```

Host entries must be explicit. Do not add a wildcard such as `*.example.com`. When an asset is limited to a URL path, set `allowedPaths`; all other paths on that host are rejected. The allowlist uses path-segment boundaries, so `/api/v1` includes `/api/v1/items` but not `/api/v10`.

## Run the current experimental assessment

Build the worker:

```bash
pnpm install
pnpm --filter @shannon/worker run build
```

Copy the example scope and edit it to list only the exact assets you are authorized to test:

```bash
cp configs/blackbox-scope.example.json ./my-scope.json
```

Run the bounded assessment:

```bash
pnpm blackbox --url https://staging.example.com \
  --scope ./my-scope.json \
  --confirm-authorized \
  --max-pages 25 \
  --max-depth 2 \
  --max-duration-ms 120000 \
  --min-request-interval-ms 1000 \
  --probe-reflections \
  --ai-agent \
  --probe-options \
  --discover-sitemaps \
  --discover-scripts \
  --discover-openapi \
  --out ./blackbox-results
```

## AI-planned safe checks

The opt-in `--ai-agent` mode sends only redacted discovered URL metadata and safe parameter names to the configured OpenAI-compatible model. The planner may select at most 10 checks from five local tools: an OPTIONS method inventory, a CORS origin-reflection check, an inert reflected-markup probe, a no-follow open-redirect check, and a differential input-error check. It cannot supply arbitrary URLs, methods, or payloads. The runner maps opaque target IDs back to discovered URLs, enforces exact host/path scope, and executes the checks through the rate-limited HTTP client. The results are added to the assessment before AI triage; the model receives metadata and bounded observations, not response bodies or credentials.

The input-error check is limited to a short allowlist of search/filter query names, compares a normalized baseline GET with one fixed single-quote GET variation, caps each response at 64 KB, and flags only a database-error pattern that appears in the changed response but not the baseline. It never uses extraction, boolean, stacked-query, or time-delay payloads and stores no response text; the result is a low-confidence manual-review lead, not a confirmed SQL injection. The CORS check sends OPTIONS with a fixed reserved test origin and never follows redirects. The open-redirect check substitutes a discovered redirect-intent query parameter with a reserved `.invalid` destination and inspects the Location header without contacting that destination. A reflected origin is an informational lead; no credentialed browser read is attempted. The agent does not perform exploit execution or confirm impact. Findings remain observations or unverified hypotheses and require human validation. Configure `OPENAI_API_KEY`, `OPENAI_MODEL`, and optionally `OPENAI_BASE_URL`. This mode makes two model calls: one for test selection and one for optional hypothesis triage.

## Inert reflected-input checks

The opt-in `--probe-reflections` mode replaces values in already discovered, non-sensitive query parameters with a unique inert custom-element marker and sends bounded GET requests. It does not execute scripts or submit forms. If the raw marker is reflected in an HTML response, the report records an informational manual-review lead, not a confirmed XSS finding. Sensitive parameter names, out-of-scope paths, state-changing routes, redirects, and non-HTML responses are skipped. At most 20 probes run, with the configured minimum request interval and response-byte cap. Use this only when the program permits active testing and the exact paths are in scope.

## Optional authenticated crawling

For an authorized authenticated assessment, create a local JSON file containing only the required request headers:

```json
{
  "Authorization": "Bearer REPLACE_WITH_TEST_TOKEN",
  "User-Agent": "HackerOne/YOUR_HANDLE",
  "X-HackerOne": "YOUR_HANDLE",
  "Cookie": "session=REPLACE_WITH_TEST_SESSION"
}
```

Restrict its permissions and pass it to the CLI:

```bash
chmod 600 ./blackbox-headers.json
pnpm blackbox --url https://staging.example.com \
  --scope ./my-scope.json \
  --confirm-authorized \
  --headers-file ./blackbox-headers.json \
  --out ./blackbox-auth-results
```

Only a small allowlist of authentication/CSRF headers is accepted, along with `User-Agent`, `X-HackerOne`, and `Origin` for controlled CORS tests for programs that require researcher identification. For HackerOne programs, set those values exactly as the program policy specifies. Headers are sent only over HTTPS and only to the original origin; they are dropped on cross-origin redirects and HTTPS-to-HTTP redirects. The CLI validates the target against the scope file before opening credential files. Scope and header files must be regular files under real, non-symlink parent directories; file symlinks and POSIX group/other permissions are rejected. Common state-changing URL paths (such as logout, delete, checkout, and transfer) are skipped for every crawl, even without authentication, and a matching starting URL is rejected. The CLI rejects header files with group/other permissions on POSIX systems. Header values are not written to reports or sent to AI triage. The local filename blackbox-headers.json is ignored by Git.

## Run Blackbox inside the Shannon Temporal workflow

The main Shannon worker can optionally run the passive Blackbox assessment after its browser authentication validation and before the source-assisted recon/vulnerability phases. This keeps the session file within the same workflow lifetime and lets Temporal track/retry the activity.

```bash
pnpm temporal:worker https://staging.example.com /absolute/path/to/workspace \
  --task-queue shannon-blackbox-run \
  --blackbox \
  --confirm-authorized
```

The CLI requires `--confirm-authorized` whenever `--blackbox` is selected. Programmatic Temporal starts must also set `blackboxAuthorized: true`; the workflow rejects Blackbox runs without that explicit attestation. The activity pins scope to the exact hostname and port from the supplied target URL, caps the crawl at 25 pages and depth 2, applies a five-minute total crawl deadline, limits each request to 10 seconds and 1 MB, and enables bounded sitemap, same-origin JavaScript, and OpenAPI JSON discovery plus read-only OPTIONS method inventory. It loads a filtered copy of Shannon's private Playwright `auth-state.json` into an isolated browser session; only cookies whose domains match the exact target host and the same-origin localStorage entries are retained. The temporary copy is restricted to the Blackbox output directory's private permissions and removed when the activity ends. Cross-origin cookies and storage are excluded. The browser route blocks cross-origin traffic, non-read-only methods, state-changing URL patterns, and requests after its fixed request cap. Discovery follows only in-scope ordinary navigation links; it observes forms and resources without submitting forms or clicking controls. Stored values stay in the private browser context and are never reported. If no authentication is configured, discovery runs with an empty storage state.

## Read-only transaction scenarios

The standalone CLI accepts an optional private JSON suite for bounded sequences of explicitly listed HTTP requests:

```json
{
  "contexts": {},
  "scenarios": [
    {
      "id": "profile-read",
      "steps": [
        {
          "id": "profile",
          "method": "GET",
          "url": "https://staging.example.com/api/profile",
          "expectedStatusCodes": [200]
        },
        {
          "id": "settings",
          "method": "HEAD",
          "url": "https://staging.example.com/api/settings",
          "expectedStatusCodes": [200, 204]
        }
      ]
    }
  ]
}
```

Run it with `--transactions-file ./transactions.json`. A suite may also include an optional `authorizationChecks` array to compare one record explicitly owned by a designated test account under two designated test identities. Each check is read-only GET/HEAD and is limited to URLs, contexts, and status expectations supplied in the private file. Example:

```json
{
  "contexts": {
    "owner": { "origin": "https://staging.example.com", "headers": { "Authorization": "Bearer OWNER_TEST_TOKEN" } },
    "second-user": { "origin": "https://staging.example.com", "headers": { "Authorization": "Bearer SECOND_TEST_TOKEN" } }
  },
  "scenarios": [],
  "authorizationChecks": [{
    "id": "owner-record-boundary",
    "url": "https://staging.example.com/api/records/RECORD_CREATED_BY_OWNER",
    "ownerContext": "owner",
    "otherContext": "second-user"
  }]
}
```

The suite can also discover record IDs from a collection endpoint that returns records belonging only to the owner test identity. Configure `authorizationDiscoveries` in the same private file:

```json
{
  "contexts": {
    "owner": { "origin": "https://staging.example.com", "headers": { "Authorization": "Bearer OWNER_TEST_TOKEN" } },
    "second-user": { "origin": "https://staging.example.com", "headers": { "Authorization": "Bearer SECOND_TEST_TOKEN" } }
  },
  "scenarios": [],
  "authorizationDiscoveries": [{
    "id": "owned-records",
    "collectionUrl": "https://staging.example.com/api/records",
    "ownerContext": "owner",
    "otherContext": "second-user",
    "recordsPointer": "/items",
    "idField": "id",
    "itemUrlTemplate": "https://staging.example.com/api/records/{id}",
    "maxRecords": 5
  }]
}
```

The tool reads the collection using the owner test identity, extracts IDs at the configured JSON Pointer, then issues read-only GETs for each selected item first as the owner and then as the second designated test identity. The endpoint and same-origin item template must both fit the explicit scope and avoid state-changing URL patterns. The default is five records per collection and the hard limit is 20. It keeps IDs and response data only in memory for the check; reports contain aggregate counts, redacted collection URL, status, and generic error code. A response accessible to the second identity is a manual-review lead, not a confirmed authorization vulnerability. Use only records created for this test and accounts explicitly allowed by the program.

Use only records created for the test and accounts explicitly designated by the program. By default, the owner is expected to receive 2xx and the second identity 401/403/404; change status expectations only when the application's documented behavior requires it. If the second identity receives an unexpected status, or the owner request fails, the result is `needs-review`, not a confirmed IDOR. Response bodies are never retained. The file must be private (`chmod 600` on POSIX). A suite allows at most 20 scenarios and 100 steps. It supports only GET, HEAD, and OPTIONS; each step still passes the configured host/port/path scope, DNS pinning, redirect, timeout, and state-changing URL checks. Optional authentication contexts are bound to one exact HTTPS origin. Response bodies and credential values are never written to results; only redacted URLs, methods, status codes, generic error codes, and differential identity status comparisons are retained in `transactions.json` and the main JSON/Markdown report. A mismatch is labeled `needs-review`, never a confirmed vulnerability. These scenarios do not submit forms, mutate parameters, or prove exploit impact.

The standalone CLI writes `report.json`, `report.md`, and `report.sarif` under `--out` (default `./blackbox-results`); the Temporal activity writes under its private workspace deliverables directory. When transaction checks run, `transactions.json` is also written and their sanitized outcomes are included in the main JSON and Markdown report. SARIF contains vulnerability observations only, not test status comparisons. Output directories/files use private permissions on POSIX systems; symlinked ancestors are rejected. The option is opt-in and requires `--confirm-authorized` to attest that the exact target is covered by written permission; normal Shannon runs are unchanged. It cannot be combined with `--validate-auth` or `--validate-model`.

## Reuse Playwright authentication cookies

The standalone CLI can replay matching cookies for HTTP crawling. Add `--browser-discovery` to also run bounded same-origin Playwright discovery and restore the target origin's localStorage in an isolated browser context:

```bash
chmod 600 ./auth-state.json
pnpm blackbox --url https://staging.example.com \
  --scope ./my-scope.json \
  --confirm-authorized \
  --storage-state-file ./auth-state.json \
  --browser-discovery \
  --out ./blackbox-auth-results
```

The loader rejects symlinks in every parent path component, symlink/non-regular files, files larger than 1 MB, and POSIX files with group/other permissions. Cookie path matching observes segment boundaries (so `/account` does not match `/accounting`). For HTTP requests, only the Playwright `cookies` array is consumed, and partitioned cookies are skipped because the HTTP client cannot reproduce the browser's top-level-site partition context. With `--browser-discovery`, the CLI creates a private temporary state file containing only cookies applicable to the exact target host and localStorage entries for the exact target origin, invokes bounded Playwright discovery, then removes the temporary file. Browser requests remain same-origin and read-only; forms are observed but never submitted, links are not clicked, and the browser's request/page/time limits apply. Cookie name/value/domain/path/expiry/secure attributes are checked (values must use valid cookie-octets), and matching cookies are recalculated for every request and redirect. Cookie replay is restricted to the original HTTPS origin; cookies are never forwarded to another origin. Common state-changing path exclusions remain enabled for authenticated and unauthenticated crawls. Do not combine this option with a `Cookie` header in `--headers-file`.

Without `--browser-discovery`, this is HTTP cookie replay and does not execute JavaScript or restore localStorage. The optional browser mode requires the `playwright-cli` executable available to the worker environment; if unavailable or if navigation fails, the assessment records a generic browser-discovery failure and continues with HTTP discovery.

## Use Codex with your ChatGPT login

The standalone CLI can use the locally installed Codex CLI account instead of an OpenAI API key. Install Codex CLI and sign in once in your terminal:

```bash
codex login
codex --version
```

Then select the local Codex backend. The Codex CLI must be available on `PATH`; the scan does not need `OPENAI_API_KEY` or `OPENAI_MODEL`.

```bash
pnpm blackbox --url https://staging.example.com \
  --scope ./my-scope.json \
  --confirm-authorized \
  --ai-agent \
  --ai-provider codex-cli \
  --out ./blackbox-results
```

Use `--ai-triage --ai-provider codex-cli` if you only want AI triage and do not want the agent to select active checks. Optionally set `CODEX_MODEL` to a model available to your signed-in Codex account. This backend is for local standalone CLI runs; it does not transfer your login to a remote Temporal worker.

For each inference, Shannon invokes `codex exec` in a temporary empty directory with ephemeral sessions, a read-only sandbox, shell/web tools disabled, and Codex user configuration ignored. The CLI still uses its existing local sign-in. Shannon supplies only redacted assessment metadata and never forwards target cookies, authorization headers, response bodies, or API keys. Codex output is passed through the same strict JSON validation and safety checks as the API backend. A completed Codex response is still a planning/triage result, not proof of a vulnerability.

See the official [Codex CLI guide](https://developers.openai.com/codex/cli) for installation and account sign-in details.

## Optional AI triage

AI triage is opt-in and uses an OpenAI-compatible Chat Completions endpoint. Configure:

```bash
export OPENAI_API_KEY="your-provider-key"
export OPENAI_MODEL="your-compatible-model"
# Optional for a compatible gateway or local loopback model:
export OPENAI_BASE_URL="https://api.openai.com/v1"
```

Then add `--ai-triage` to the `pnpm blackbox` command. Remote provider URLs must use HTTPS; HTTP is accepted only for loopback local models. AI triage receives redacted URLs, endpoint metadata, and deterministic observations—not response bodies, cookie values, or form values. The serialized evidence sent to the provider is capped at 512 KB, and provider responses are capped at 1 MB. All query parameter values are redacted in persisted reports and AI triage evidence. Sensitive or unusual parameter names are redacted too; only safe, short parameter-name metadata is sent to AI triage.

AI output is labeled as hypotheses with confidence and severity estimates. It is not exploit verification, must not be reported as a confirmed vulnerability, and is excluded from SARIF results until independently validated. The model is instructed to treat all target-derived metadata as untrusted input.

The command writes `report.json`, `report.md`, and `report.sarif` to the output directory. The summary includes the number of unique parameter names discovered across forms, navigation URLs, and API references. The Markdown report also categorizes discovered names (for example pagination, search, identifiers, redirects, file and URL inputs) as passive inventory only; all query values are redacted, sensitive or unusual parameter names are hidden, and no parameter values are retained. The CLI refuses to reuse an existing output directory. Report URLs redact all query values, URL credentials, fragments, common sensitive path segments, and long secret-shaped path segments. This is an experimental standalone command; it does not invoke Shannon's existing Temporal pentest pipeline.

## Current module capabilities

- `scope.ts`: deterministic URL and policy validation.
- `network-safety.ts`: public-IP validation for IPv4/IPv6 and fail-closed DNS checks.
- `target-validator.ts`: combines scope and network validation.
- `safe-http-client.ts`: pinned HTTP(S) requests, bounded response bodies, redirect revalidation, per-request total deadlines, and caller cancellation. Temporal cancellation aborts in-flight HTTP requests and prevents queued crawl requests from starting. The crawler additionally enforces a 120-second total budget by default (`--max-duration-ms`, maximum 15 minutes), including sitemap, script, OpenAPI, OPTIONS, and page requests.
- `browser-discovery.ts`: bounded Playwright CLI discovery in Temporal runs. It loads an exact-origin filtered state file, blocks cross-origin and non-read-only requests, caps pages/depth/requests/time, and records rendered navigation, forms, scripts, and API resources without interacting with controls.\n- `security-agent.ts`: AI chooses only from locally implemented, scope-validated bounded checks; it cannot issue requests directly.
- `input-probes.ts`: optional inert reflection checks and a differential fixed-quote database-error check for a narrow allowlist of search/filter parameter names. Response bodies are inspected in memory only and never retained.\n- `input-probes.ts`: optional bounded reflected-markup checks using inert markers; raw reflection is reported only as an informational manual-review lead, never as confirmed XSS.\n- `transaction-tests.ts`: bounded read-only GET/HEAD/OPTIONS scenarios with exact-origin credential contexts. It records redacted status metadata only and labels mismatches for review.\n- `crawler.ts`: sequential, bounded HTML link discovery. The opt-in `--discover-openapi` mode fetches at most five common same-origin OpenAPI JSON locations (512 KB each), extracts at most 500 in-scope path/method references and query/path parameter names, does not trust or fetch OpenAPI `servers` URLs, discards cross-origin path keys, resolves paths against the target origin, and never calls the discovered operations. It follows ordinary anchor links only. It also records form actions and parameter names (including query-string parameter names on navigation/API references, with sensitive parameter names redacted in reports), script URLs, common API route references, and statically recognizable inline SPA calls (`fetch`, Axios, and XMLHttpRequest) with inferred HTTP methods as passive inventory; the opt-in sitemap mode reads robots.txt, records Disallow paths as hints without crawling them, and reads up to three in-scope sitemap documents (at most 100 locations per sitemap). It does not submit forms or execute JavaScript. Inline script call sites are parsed statically; the opt-in `--discover-scripts` mode fetches at most 10 same-origin JavaScript assets (up to 256 KB each), never follows a cross-origin final redirect for parsing, and applies the normal scope and state-changing-URL exclusions. For each fetched script it may retrieve at most one explicitly referenced same-origin source map (10 total, 256 KB each), validates the source-map structure, and reports only aggregate source counts; source code and filenames are discarded.
- `security-headers.ts`: passive HTTP response-header observations for HSTS, CSP script/object/base-uri directives, framing, MIME sniffing, referrer policy, permissions policy, CORS wildcard/null-origin policies, and security attributes on session-like cookies. Wildcard CORS with credentials is explicitly reported as an informational configuration observation, not credential exposure.
- `http-methods.ts`: interprets the `Allow` response header from an opt-in OPTIONS probe as an informational method inventory.
- `transport-security.ts`: observes HTTPS-to-HTTP downgrade redirects and HTTP script/form references on HTTPS pages.
- `exposure-checks.ts`: scans bounded text responses for common credential-like patterns, database error details, stack traces, directory listings, and phpinfo disclosures; matched secret values and diagnostic fragments are never stored or reported. These are disclosure leads, not proof of injection.
- `ai-triage.ts`: optional OpenAI-compatible metadata-only triage that emits unverified hypotheses and validates their cited evidence URLs.
- `report.ts`: emits Markdown and SARIF 2.1.0 reports while marking header results as observations, not confirmed exploits.
- `assessment.ts`: orchestrates the bounded crawl, passive header/cookie analysis, optional OPTIONS probe, optional sitemap discovery, optional AI triage, and report rendering.
- `index.ts`: exports the module surface.

## Crawler limits

The crawler defaults to 25 pages, depth 2, a 10-second request deadline, a 1 MB response cap, and a one-second minimum gap between network requests in CLI runs (60 requests per minute maximum before redirects). Page count is capped at 100, depth at 5, each request deadline at 120 seconds, and each response body at 10 MB. Every fetched URL goes through the safe HTTP client. Links outside the explicit scope and excluded paths are discarded before DNS resolution.

## Validation

The blackbox safety workflow builds the worker, runs the compiled Blackbox, authentication-state, and Temporal authorization `node:test` suites, smoke-tests both CLI and Temporal authorization gates, and runs the worker TypeScript check. The standalone `pnpm test:blackbox` command runs the compiled Blackbox module suites.

## Run the blackbox test suite

```bash
pnpm test:blackbox
pnpm --filter @shannon/worker run check
```

The test script compiles the worker and runs every compiled blackbox `node:test` suite.

## Optional ARTEX active-assessment handoff

The standalone tool can submit its local discovery report to the separate ARTEX service, which then creates a coverage-mode web/API task. Configure the ARTEX service URL and either a session token or login credentials:

```bash
export ARTEX_BASE_URL="https://your-artex-host"
# Use one authentication method:
export ARTEX_TOKEN="your-session-token"
# or:
export ARTEX_USERNAME="ARTEX"
export ARTEX_PASSWORD="your-admin-password"
```

Submit only when the target is explicitly authorized:

```bash
pnpm blackbox --url https://staging.example.com \
  --scope ./my-scope.json \
  --confirm-authorized \
  --artex-submit \
  --artex-confirm-domain-egress \
  --out ./blackbox-results
```

**Important ARTEX scope caveat:** ARTEX's domain egress allowlist uses suffix matching and does not restrict ports. Approving a subdomain can therefore permit its descendants and any port. The additional confirmation flag is mandatory and acknowledges that broader network boundary. The ARTEX task is created with Turbo disabled and target-gate approval enabled; the adapter then adds an operator-approved scope row. It does not forward local authenticated-crawl headers, Playwright cookies, or their values to ARTEX. The task prompt contains only aggregate discovery counts plus validated rule IDs and severities; untrusted finding titles, evidence text, endpoint paths, and query strings are omitted. Current ARTEX handoff requires a hostname; IP-literal targets are rejected by the local DNS safety policy. If ARTEX submission fails, the local JSON/Markdown/SARIF reports remain available.

## Persistent finding lifecycle

Each assessment imports deterministic observations into a local JSON findings store. The default path is `./blackbox-findings.json`; override it with `--findings-store <path>`. The store is separate from per-run reports, so an observation can retain its first-seen date, last-seen date, analyst disposition, and note across later runs.

List the current store:

```bash
pnpm blackbox findings list --store ./blackbox-findings.json
```

Update one finding after human review (copy its 64-character ID from the list output):

```bash
pnpm blackbox findings set --store ./blackbox-findings.json \
  --id FINDING_ID \
  --status confirmed \
  --note "Confirmed manually on the authorized test environment."
```

Supported dispositions are `observed`, `needs-review`, `confirmed`, `false-positive`, and `accepted-risk`. Every disposition other than `observed` requires an analyst note. Re-scanning refreshes evidence and last-seen timestamps without silently changing a human disposition. AI-generated hypotheses are not imported into this store and cannot be marked confirmed through AI triage.

The store is local JSON, written with restrictive file permissions and an atomic replacement. Treat it as sensitive assessment data, back it up securely, and do not commit it to source control. It is currently intended for a single local writer; it is not a multi-user database or a distributed findings service.

## Known limitations before production use

- The Blackbox assessment is available through the experimental standalone `pnpm blackbox` CLI and as an opt-in activity in Shannon's Temporal workflow. It is not enabled for ordinary runs.
- DNS work is bounded by the client deadline at the orchestration layer, but Node's promise-based `dns.lookup` operation itself is not cancellable through this resolver interface. A timed-out lookup cannot trigger a later HTTP request, but the underlying OS lookup may finish in the background.
- HTML extraction is deliberately conservative and is not a full browser DOM parser. Statically recognizable routes in inline scripts and optionally fetched same-origin JavaScript assets are inventoried, but runtime-generated routes and client-side navigation are not discovered.
- The crawler is sequential and supports optional protected static auth headers plus path/domain/expiry-aware cookie replay from a private Playwright storage-state file. Shannon's Temporal workflow can run its existing browser-driven authentication before the passive activity and reuse the saved cookie portion. The Blackbox crawler itself does not drive a browser, restore localStorage, submit forms, mutate parameters, run active vulnerability checks, or verify exploits.
- The current AI triage only prioritizes hypotheses from metadata; it does not autonomously validate or exploit them.
- The ARTEX handoff is implemented and covered by mocked integration tests, but a live ARTEX service end-to-end run has not been performed in this repository validation. The Temporal integration runs the passive Blackbox activity; it is not yet a unified autonomous browser-driven vulnerability-verification phase.
- Passive header and cookie checks are limited to the headers visible on the response supplied to the analyzer. Secret-pattern checks are heuristic, only scan supported text content types, and intentionally omit matched values.  cookie-name heuristics may miss custom session-cookie names, and these checks do not assess application context or prove impact.
- Report generation includes deterministic observations and optional AI-generated hypotheses. It does not create exploit-confirmed vulnerability findings.
- A successful build or unit test run does not establish authorization to scan a target. Operators must have explicit written permission and configure the exact authorized hosts and paths.

This is an evolving development module, not a claim that the full blackbox product is production-ready.
