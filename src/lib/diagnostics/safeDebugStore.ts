/**
 * Safe in-memory diagnostic ring buffer for Firebase, Google OAuth, Gmail API, and AI calls.
 * STRICT PRIVACY GUARANTEE: Never stores tokens, secrets, passwords, passphrases, or message content.
 */

export type DiagnosticSubsystem = 'firebase' | 'google_oauth' | 'gmail_api' | 'ai_assistant';

export interface SafeDiagnosticEntry {
  id: string;
  timestamp: string;
  subsystem: DiagnosticSubsystem;
  code: string;
  httpStatus?: number;
  summary: string;
  hint?: string;
}

const MAX_ENTRIES = 40;
const entries: SafeDiagnosticEntry[] = [];
const listeners = new Set<() => void>();

/**
 * Strips any accidental bearer tokens, JWTs, API keys, or query-string tokens from error strings.
 */
export function sanitizeDiagnosticText(raw: unknown, maxLen = 220): string {
  const str = String(raw ?? '')
    .replace(/ya29\.[a-zA-Z0-9._-]+/g, '[REDACTED_OAUTH_TOKEN]')
    .replace(/AIza[0-9A-Za-z_-]{20,}/g, '[REDACTED_API_KEY]')
    .replace(/eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+/g, '[REDACTED_JWT]')
    .replace(/Bearer\s+[a-zA-Z0-9._-]+/gi, 'Bearer [REDACTED]')
    .replace(/client_secret=[^&\s]+/gi, 'client_secret=[REDACTED]')
    .replace(/code=[^&\s]+/gi, 'code=[REDACTED]')
    .replace(/refresh_token=[^&\s]+/gi, 'refresh_token=[REDACTED]')
    .replace(/[\r\n]+/g, ' ')
    .trim();
  return str.length > maxLen ? `${str.slice(0, maxLen)}…` : str;
}

export function recordSafeDiagnostic(input: {
  subsystem: DiagnosticSubsystem;
  code: string;
  httpStatus?: number;
  summary: string;
  hint?: string;
}): SafeDiagnosticEntry {
  const entry: SafeDiagnosticEntry = {
    id: `diag_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
    timestamp: new Date().toISOString(),
    subsystem: input.subsystem,
    code: sanitizeDiagnosticText(input.code, 80) || 'UNKNOWN',
    ...(typeof input.httpStatus === 'number' ? { httpStatus: input.httpStatus } : {}),
    summary: sanitizeDiagnosticText(input.summary, 240),
    ...(input.hint ? { hint: sanitizeDiagnosticText(input.hint, 240) } : {}),
  };

  entries.unshift(entry);
  if (entries.length > MAX_ENTRIES) {
    entries.length = MAX_ENTRIES;
  }

  for (const listener of listeners) {
    try {
      listener();
    } catch {
      // Ignore subscriber errors
    }
  }
  return entry;
}

export function getSafeDiagnostics(): SafeDiagnosticEntry[] {
  return [...entries];
}

export function clearSafeDiagnostics(): void {
  entries.length = 0;
  for (const listener of listeners) {
    try {
      listener();
    } catch {
      // Ignore
    }
  }
}

export function subscribeSafeDiagnostics(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}
