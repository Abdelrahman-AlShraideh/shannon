export {
  runSafeTransactionSuite,
  type SafeTransactionAuthContext,
  type SafeTransactionOptions,
  type SafeTransactionScenario,
  type SafeTransactionScenarioResult,
  type SafeTransactionStep,
  type SafeTransactionStepResult,
  type SafeTransactionSuite,
  type SafeTransactionSuiteResult,
} from './transaction-tests.js';
export {
  discoverWithPlaywright,
  type BrowserDiscoveryOptions,
  type PlaywrightCliRunner,
} from './browser-discovery.js';
export {
  validateTargetUrl,
  type BlackboxScope,
  type ScopeDecision,
} from './scope.js';

export {
  isPublicIPAddress,
  validateResolvedHost,
  type NetworkSafetyCode,
  type NetworkSafetyResult,
} from './network-safety.js';

export {
  validateTarget,
  type TargetValidationResult,
} from './target-validator.js';

export {
  createSafeHttpClient,
  safeHttpRequest,
  safeNodeHttpTransport,
  SafeHttpError,
  type SafeHttpErrorCode,
  type SafeHttpMethod,
  type SafeHttpOptions,
  type SafeHttpResponse,
  type SafeHttpTarget,
  type SafeHttpCookie,
  type SafeHttpTransport,
  type SafeHttpTransportResponse,
  type SafeResolver,
} from './safe-http-client.js';

export {
  crawlTarget,
  extractHtmlLinks,
  extractHtmlReferences,
  extractJavaScriptReferences,
  type DiscoveredReference,
  type DiscoveredReferenceKind,
  type CrawlFailure,
  type CrawlOptions,
  type CrawlResult,
  type CrawledPage,
  type SafeRequest,
} from './crawler.js';

export {
  analyzeSecurityHeaders,
  type HeaderAnalysisOptions,
  type HeaderFinding,
  type HeaderFindingSeverity,
} from './security-headers.js';

export {
  createBlackboxReport,
  renderMarkdownReport,
  renderSarifReport,
  type BlackboxReport,
  type BlackboxReportFinding,
  type SarifLog,
} from './report.js';

export { probeReflectedMarkup, type InputProbeOptions } from './input-probes.js';
export {
  createOpenAiCompatibleSecurityAgent,
  runBlackboxSecurityAgent,
  type AgentCheckKind,
  type AgentCheckPlanItem,
  type AgentCheckTarget,
  type BlackboxSecurityAgent,
  type OpenAiCompatibleAgentOptions,
  type SecurityAgentRunOptions,
} from './security-agent.js';

export {
  runBlackboxAssessment,
  type BlackboxAssessmentOptions,
  type BlackboxAssessmentResult,
} from './assessment.js';

export {
  analyzeAllowedMethods,
} from './http-methods.js';

export {
  createOpenAiCompatibleTriage,
  type AiHypothesis,
  type AiHypothesisCategory,
  type AiHypothesisConfidence,
  type AiHypothesisSeverity,
  type AiTriageProvider,
  type AiTriageResult,
  type OpenAiCompatibleTriageOptions,
} from './ai-triage.js';

export {
  analyzeTransportSecurity,
} from './transport-security.js';

export {
  analyzePossibleSecretExposure,
} from './exposure-checks.js';

export {
  createArtexCoverageTask,
  type ArtexClientOptions,
  type ArtexTaskInput,
  type ArtexTaskResult,
} from './artex-client.js';

export {
  createPlaywrightStorageStateForOrigin,
  loadPlaywrightCookies,
  parsePlaywrightLocalStorageForReplay,
  parsePlaywrightStorageState,
  type PlaywrightStateCookie,
} from './playwright-storage-state.js';

export {
  loadFindingStore,
  syncFindingStore,
  setFindingDisposition,
  FindingStoreError,
  type FindingDisposition,
  type FindingStore,
  type FindingStoreSyncResult,
  type StoredFinding,
} from './findings-store.js';

export {
  analyzeParameterInventory,
  classifyParameterName,
  type ParameterCategory,
  type ParameterInventoryEntry,
} from './parameter-analysis.js';
