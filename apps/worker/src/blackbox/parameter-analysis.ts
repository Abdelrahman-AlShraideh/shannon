import type { CrawlResult } from './crawler.js';

export type ParameterCategory =
  | 'sensitive'
  | 'identifier'
  | 'pagination'
  | 'search'
  | 'redirect'
  | 'url'
  | 'file'
  | 'filter'
  | 'other';

export interface ParameterInventoryEntry {
  readonly name: string;
  readonly category: ParameterCategory;
  readonly occurrences: number;
  readonly referenceCount: number;
}

const SENSITIVE_NAME = /(token|secret|password|passwd|api[_-]?key|private[_-]?key|authorization|auth|bearer|session|cookie|code|state|nonce|signature|credential|csrf|xsrf|\bsid\b|\bjwt\b)/iu;
const SAFE_PARAMETER_NAME = /^[a-z0-9_.-]{1,64}$/iu;

export function sanitizeParameterName(name: string): string {
  return SENSITIVE_NAME.test(name) || !SAFE_PARAMETER_NAME.test(name)
    ? '[REDACTED]'
    : name;
}

const CATEGORY_PATTERNS: ReadonlyArray<readonly [ParameterCategory, RegExp]> = [
  ['identifier', /^(id|.*_id|.*Id|uid|uuid|account|user|tenant|org)$/iu],
  ['pagination', /^(page|per_page|perpage|limit|offset|cursor|start|count|size)$/iu],
  ['search', /^(q|query|search|keyword|term)$/iu],
  ['redirect', /^(redirect|redirect_uri|return|return_to|next|callback|continue|destination)$/iu],
  ['url', /^(url|uri|target|dest|endpoint|host|domain)$/iu],
  ['file', /^(file|filename|filepath|path|document|download|attachment)$/iu],
  ['filter', /^(filter|sort|order|orderby|direction|status|type|category|tag)$/iu],
];

export function classifyParameterName(name: string): ParameterCategory {
  if (SENSITIVE_NAME.test(name)) return 'sensitive';
  for (const [category, pattern] of CATEGORY_PATTERNS) {
    if (pattern.test(name)) return category;
  }
  return 'other';
}

/**
 * Build a passive inventory only. Categories are heuristics, not vulnerability
 * signals; parameter values are never retained and sensitive names are redacted.
 */
export function analyzeParameterInventory(crawl: CrawlResult): ParameterInventoryEntry[] {
  const entries = new Map<string, { category: ParameterCategory; occurrences: number; references: Set<string> }>();

  for (const page of crawl.pages) {
    for (const reference of page.references) {
      const referenceKey = `${reference.kind}:${reference.method ?? ''}:${reference.url}`;
      for (const rawName of reference.parameters ?? []) {
        const category = classifyParameterName(rawName);
        const name = sanitizeParameterName(rawName);
        const key = `${category}:${name.toLowerCase()}`;
        const current = entries.get(key) ?? {
          category,
          occurrences: 0,
          references: new Set<string>(),
        };
        current.occurrences++;
        current.references.add(referenceKey);
        entries.set(key, current);
      }
    }
  }

  return [...entries.entries()]
    .map(([key, value]) => {
      const normalizedName = key.slice(key.indexOf(':') + 1);
      return {
        name: normalizedName === '[redacted]' ? '[REDACTED]' : normalizedName,
        category: value.category,
        occurrences: value.occurrences,
        referenceCount: value.references.size,
      };
    })
    .sort((a, b) => a.category.localeCompare(b.category) || a.name.localeCompare(b.name));
}
