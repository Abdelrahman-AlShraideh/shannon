import { createOpenAiCompatibleTriage, type AiTriageProvider } from './ai-triage.js';
import { createOpenAiCompatibleSecurityAgent, type BlackboxSecurityAgent } from './security-agent.js';
import { createCodexCliFetch, type CodexCliProviderOptions, type CodexPromptRunner } from './codex-cli-provider.js';

const CODEX_CLI_MODEL_LABEL = 'codex-cli';

export function createCodexCliTriage(
  options: CodexCliProviderOptions = {},
  runner?: CodexPromptRunner,
): AiTriageProvider {
  const fetcher = runner === undefined
    ? createCodexCliFetch(options)
    : createCodexCliFetch(options, runner);
  return createOpenAiCompatibleTriage({
    apiKey: 'local-codex-login',
    model: options.model ?? CODEX_CLI_MODEL_LABEL,
    timeoutMs: options.timeoutMs ?? 120_000,
  }, fetcher);
}

export function createCodexCliSecurityAgent(
  options: CodexCliProviderOptions = {},
  runner?: CodexPromptRunner,
): BlackboxSecurityAgent {
  const fetcher = runner === undefined
    ? createCodexCliFetch(options)
    : createCodexCliFetch(options, runner);
  return createOpenAiCompatibleSecurityAgent({
    apiKey: 'local-codex-login',
    model: options.model ?? CODEX_CLI_MODEL_LABEL,
    timeoutMs: options.timeoutMs ?? 120_000,
  }, fetcher);
}
