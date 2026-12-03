export type AssistantReasoningMode = 'standard' | 'deep' | 'fast';

/**
 * Single source of truth for AegisNotify Assistant model IDs.
 * Official Gemini API models:
 * - General / Deep: gemini-4-hydrogen (Deep sets ThinkingLevel.HIGH)
 * - Fast: gemini-3.1-flash-lite (sets ThinkingLevel.MINIMAL)
 * Overridable on the server via ASSISTANT_MODEL, ASSISTANT_DEEP_MODEL, ASSISTANT_FAST_MODEL.
 */
export const ASSISTANT_MODELS = {
  general: 'gemini-4-hydrogen',
  deep: 'gemini-4-hydrogen',
  fast: 'gemini-3.1-flash-lite',
} as const;

export const FALLBACK_ASSISTANT_MODELS: readonly string[] = [
  'gemini-4-hydrogen',
  'gemini-3.1-flash-lite',
  'gemini-2.5-flash',
];

export interface AssistantModelEnv {
  ASSISTANT_MODEL?: string;
  ASSISTANT_DEEP_MODEL?: string;
  ASSISTANT_FAST_MODEL?: string;
}

export function resolveAssistantModelForMode(
  requestedMode: AssistantReasoningMode = 'standard',
  env: AssistantModelEnv = typeof process !== 'undefined' && process.env ? process.env : {}
): string {
  const generalOverride = (env.ASSISTANT_MODEL || '').trim();
  const deepOverride = (env.ASSISTANT_DEEP_MODEL || '').trim();
  const fastOverride = (env.ASSISTANT_FAST_MODEL || '').trim();

  if (requestedMode === 'fast') {
    return fastOverride || ASSISTANT_MODELS.fast;
  }
  if (requestedMode === 'deep') {
    return deepOverride || generalOverride || ASSISTANT_MODELS.deep;
  }
  return generalOverride || ASSISTANT_MODELS.general;
}

/**
 * Builds the ordered list of models to try for a request:
 * primary configured model first, followed by deduplicated known-good fallback models.
 */
export function buildAssistantModelFallbackChain(
  requestedMode: AssistantReasoningMode = 'standard',
  env: AssistantModelEnv = typeof process !== 'undefined' && process.env ? process.env : {}
): string[] {
  const primary = resolveAssistantModelForMode(requestedMode, env);
  const ordered = [primary, ...FALLBACK_ASSISTANT_MODELS];
  const seen = new Set<string>();
  const result: string[] = [];
  for (const model of ordered) {
    const trimmed = model.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      result.push(trimmed);
    }
  }
  return result;
}
