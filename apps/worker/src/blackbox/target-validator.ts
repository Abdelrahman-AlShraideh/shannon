import {
  validateTargetUrl,
  type BlackboxScope,
} from './scope.js';

import {
  validateResolvedHost,
  type NetworkSafetyResult,
} from './network-safety.js';

export type TargetValidationResult =
  | {
      allowed: true;
      url: string;
      hostname: string;
      addresses: string[];
    }
  | {
      allowed: false;
      stage: 'scope' | 'network';
      reason: string;
    };

export async function validateTarget(
  rawUrl: string,
  scope: BlackboxScope,
  resolver?: (
    hostname: string,
  ) => Promise<Array<{ address: string; family: number }>>,
): Promise<TargetValidationResult> {
  const scopeResult = validateTargetUrl(rawUrl, scope);

  if (!scopeResult.allowed) {
    return {
      allowed: false,
      stage: 'scope',
      reason: scopeResult.code,
    };
  }

  const hostname = new URL(scopeResult.normalizedUrl).hostname;

  const networkResult: NetworkSafetyResult = resolver
    ? await validateResolvedHost(hostname, resolver)
    : await validateResolvedHost(hostname);

  if (!networkResult.safe) {
    return {
      allowed: false,
      stage: 'network',
      reason: networkResult.code,
    };
  }

  return {
    allowed: true,
    url: scopeResult.normalizedUrl,
    hostname: networkResult.hostname,
    addresses: networkResult.addresses,
  };
}
