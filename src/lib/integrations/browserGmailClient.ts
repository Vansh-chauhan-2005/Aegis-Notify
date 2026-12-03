/**
 * Strictly READ-ONLY browser Gmail API client (`https://www.googleapis.com/auth/gmail.readonly`).
 *
 * Allows the browser to verify the user's Gmail session, load inbox metadata, poll for new
 * emails, and (as fallback) read a single email on demand using `Authorization: Bearer <token>`
 * directly against Google's Gmail API — completely independent of `/api/v1/connect/gmail/status`
 * and immune to any reverse proxy stripping custom `X-Google-Access-Token` headers.
 *
 * Security & privacy invariants:
 * - ONLY GET requests to Gmail API (and POST form body to oauth2.googleapis.com/tokeninfo).
 * - NEVER sends, deletes, modifies, archives, or labels any email.
 * - NEVER logs or prints access tokens.
 * - Full email bodies remain strictly transient in memory and are NEVER persisted.
 */

import {
  normalizeGmailMessage,
  type NormalizedGmailMessage,
} from './realtimeHelpers.js';
import {
  analyzeEmailRisk,
  type EmailRiskReport,
} from './emailThreatAnalyzer.js';
import {
  parseFullGmailMessage,
  type ParsedFullGmailMessage,
} from './gmailMessageParser.js';
import { GMAIL_READONLY_SCOPE_URI, hasGmailReadonlyScope } from './gmailSyncState.js';

const GMAIL_API_BASE = 'https://gmail.googleapis.com/gmail/v1/users/me';
const GOOGLE_TOKENINFO_URL = 'https://oauth2.googleapis.com/tokeninfo';
const SAFE_GMAIL_ID_RE = /^[a-zA-Z0-9_-]{4,128}$/;
const SAFE_HISTORY_ID_RE = /^[0-9]{1,32}$/;
const BROWSER_GMAIL_TIMEOUT_MS = 14_000;

const METADATA_HEADERS_QUERY =
  'format=metadata&metadataHeaders=Subject&metadataHeaders=From&metadataHeaders=To&metadataHeaders=Date&metadataHeaders=Reply-To&metadataHeaders=Return-Path&metadataHeaders=Authentication-Results&metadataHeaders=Received-SPF';

export interface BrowserScoredGmailMessage extends NormalizedGmailMessage {
  syncedToFeed?: boolean;
  risk: EmailRiskReport;
}

export interface BrowserTokenInfoResult {
  checked: boolean;
  valid: boolean;
  httpStatus?: number;
  expiresInSec: number | null;
  hasGmailReadonly: boolean;
  scope: string;
  aud: string | null;
  projectNumber: string | null;
  email: string | null;
}

export interface BrowserGmailErrorInfo {
  httpStatus: number;
  diagnosis:
    | 'token_expired'
    | 'scope_missing'
    | 'api_not_enabled'
    | 'not_test_user'
    | 'rate_limited'
    | 'transient_error'
    | 'unknown_error';
  googleReason: string;
  userMessage: string;
  consoleAction?: string;
}

/**
 * Validates that a token looks like a real Google OAuth 2.0 access token (e.g. `ya29.*`),
 * rejecting empty strings, whitespace/CRLF injection, and 3-segment JWTs (`eyJ...`) such as
 * Firebase ID tokens.
 */
export function isLikelyGoogleAccessToken(token: string | null | undefined): boolean {
  if (!token || typeof token !== 'string') return false;
  const trimmed = token.trim();
  if (trimmed.length < 20 || /[\s\r\n]/.test(trimmed)) return false;
  // Reject JWTs (Firebase ID tokens / Aegis JWTs start with eyJ and have 3 dot-separated segments)
  if (/^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(trimmed)) {
    return false;
  }
  return true;
}

/**
 * Returns true specifically when the token carries Google's standard OAuth access token prefix.
 */
export function hasGoogleAccessTokenPrefix(token: string | null | undefined): boolean {
  return typeof token === 'string' && token.trim().startsWith('ya29.');
}

export function classifyBrowserGmailError(
  httpStatus: number,
  errorBody: any
): BrowserGmailErrorInfo {
  const errObj = errorBody?.error || errorBody || {};
  const firstReason =
    (Array.isArray(errObj?.errors) && errObj.errors[0]?.reason) ||
    (Array.isArray(errObj?.details) && errObj.details[0]?.reason) ||
    (typeof errObj?.error === 'string' ? errObj.error : '') ||
    '';
  const googleStatus = String(errObj?.status || '');
  const rawMessage = String(errObj?.message || errObj?.error_description || '');
  const lowerMsg = rawMessage.toLowerCase();
  const reason = String(firstReason || googleStatus || `HTTP_${httpStatus}`);

  if (httpStatus === 401 || reason === 'invalid_grant' || lowerMsg.includes('invalid credentials')) {
    return {
      httpStatus: 401,
      diagnosis: 'token_expired',
      googleReason: reason || 'token_expired',
      userMessage: 'Session expired — click Reconnect Gmail to continue.',
      consoleAction:
        'Google popup access tokens last ~1 hour. Click Reconnect Gmail with Google to issue a fresh read-only token.',
    };
  }

  if (
    reason === 'accessNotConfigured' ||
    reason === 'SERVICE_DISABLED' ||
    lowerMsg.includes('gmail api has not been used') ||
    lowerMsg.includes('it is disabled')
  ) {
    return {
      httpStatus: 403,
      diagnosis: 'api_not_enabled',
      googleReason: reason || 'accessNotConfigured',
      userMessage: 'Gmail API is not enabled in your Google Cloud project yet (HTTP 403).',
      consoleAction:
        'Open Google Cloud Console -> APIs & Services -> Library -> search "Gmail API" -> Enable on the same project as your OAuth client.',
    };
  }

  if (
    reason === 'access_denied' ||
    lowerMsg.includes('test user') ||
    lowerMsg.includes('access blocked') ||
    lowerMsg.includes('not completed the google verification')
  ) {
    return {
      httpStatus: 403,
      diagnosis: 'not_test_user',
      googleReason: reason || 'access_denied',
      userMessage:
        'Google blocked access because your Gmail address is not listed as a Test User on the OAuth Consent Screen (HTTP 403).',
      consoleAction:
        'Open Google Cloud Console -> Google Auth Platform -> Audience -> Test users -> Add your Gmail address.',
    };
  }

  if (
    reason === 'insufficientPermissions' ||
    reason === 'ACCESS_TOKEN_SCOPE_INSUFFICIENT' ||
    lowerMsg.includes('insufficient authentication scopes') ||
    lowerMsg.includes('insufficient permission')
  ) {
    return {
      httpStatus: 403,
      diagnosis: 'scope_missing',
      googleReason: reason || 'insufficientPermissions',
      userMessage:
        'The granted Google token is missing the gmail.readonly permission (HTTP 403). Click Reconnect Gmail and check the Gmail permission box.',
      consoleAction:
        'Ensure https://www.googleapis.com/auth/gmail.readonly is added under Google Auth Platform -> Data Access.',
    };
  }

  if (
    httpStatus === 429 ||
    reason === 'rateLimitExceeded' ||
    reason === 'userRateLimitExceeded' ||
    reason === 'quotaExceeded'
  ) {
    return {
      httpStatus: 429,
      diagnosis: 'rate_limited',
      googleReason: reason || 'rateLimitExceeded',
      userMessage: 'Gmail API rate limit reached (HTTP 429). Please wait a moment and retry.',
    };
  }

  if (httpStatus === 0 || httpStatus >= 500) {
    return {
      httpStatus: httpStatus || 503,
      diagnosis: 'transient_error',
      googleReason: httpStatus === 504 ? 'TIMEOUT' : reason || 'UNAVAILABLE',
      userMessage:
        httpStatus === 504
          ? 'Gmail request timed out. Tap Retry to try again.'
          : `Temporary Gmail/network error (HTTP ${httpStatus || 503}). Tap Retry to try again.`,
    };
  }

  return {
    httpStatus,
    diagnosis: 'unknown_error',
    googleReason: reason,
    userMessage: rawMessage || `Gmail API returned HTTP ${httpStatus}.`,
  };
}

async function browserFetchJson(
  url: string,
  init: RequestInit,
  fetchImpl: typeof fetch,
  timeoutMs = BROWSER_GMAIL_TIMEOUT_MS
): Promise<{ ok: boolean; status: number; data: any }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, { ...init, signal: controller.signal });
    const data = await res.json().catch(() => null);
    return { ok: res.ok, status: res.status, data };
  } catch (err: any) {
    return {
      ok: false,
      status: err?.name === 'AbortError' ? 504 : 0,
      data: {
        error: {
          message:
            err?.name === 'AbortError'
              ? `Request timed out after ${Math.round(timeoutMs / 1000)}s.`
              : err?.message || 'Network error reaching Gmail API.',
          status: err?.name === 'AbortError' ? 'TIMEOUT' : 'NETWORK_ERROR',
        },
      },
    };
  } finally {
    clearTimeout(timer);
  }
}

function getRawHeader(raw: any, name: string): string {
  const headers: Array<{ name?: string; value?: string }> = Array.isArray(raw?.payload?.headers)
    ? raw.payload.headers
    : [];
  const target = name.toLowerCase();
  const found = headers.find((h) => String(h?.name || '').toLowerCase() === target);
  return String(found?.value || '').trim();
}

function scoreBrowserGmailMessage(raw: any): BrowserScoredGmailMessage {
  const normalized = normalizeGmailMessage(raw);
  const risk = analyzeEmailRisk({
    from: normalized.from,
    replyTo: getRawHeader(raw, 'Reply-To') || undefined,
    returnPath: getRawHeader(raw, 'Return-Path') || undefined,
    subject: normalized.subject,
    snippet: normalized.snippet,
    labelIds: normalized.labelIds,
    authenticationResults: getRawHeader(raw, 'Authentication-Results') || undefined,
    receivedSpf: getRawHeader(raw, 'Received-SPF') || undefined,
    isFullAnalysis: false,
  });
  return {
    ...normalized,
    priority: risk.riskLevel === 'HIGH' ? 'CRITICAL' : normalized.priority,
    risk,
  };
}

/**
 * Inspects a Google OAuth access token via POST form body (never query params) to read
 * `expires_in`, granted scopes, audience client ID / project number, and email.
 */
export async function inspectGoogleTokenInBrowser(
  accessToken: string,
  fetchImpl: typeof fetch = fetch
): Promise<BrowserTokenInfoResult> {
  if (!isLikelyGoogleAccessToken(accessToken)) {
    return {
      checked: true,
      valid: false,
      httpStatus: 400,
      expiresInSec: null,
      hasGmailReadonly: false,
      scope: '',
      aud: null,
      projectNumber: null,
      email: null,
    };
  }

  const res = await browserFetchJson(
    GOOGLE_TOKENINFO_URL,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ access_token: accessToken }).toString(),
    },
    fetchImpl,
    8_000
  );

  if (res.status === 400 || res.status === 401) {
    return {
      checked: true,
      valid: false,
      httpStatus: res.status,
      expiresInSec: 0,
      hasGmailReadonly: false,
      scope: '',
      aud: null,
      projectNumber: null,
      email: null,
    };
  }

  if (!res.ok || !res.data) {
    return {
      checked: false,
      valid: true,
      httpStatus: res.status,
      expiresInSec: null,
      hasGmailReadonly: true,
      scope: '',
      aud: null,
      projectNumber: null,
      email: null,
    };
  }

  const scopeStr = String(res.data.scope || '');
  const aud = typeof res.data.aud === 'string' ? res.data.aud : null;
  const projectMatch = aud ? aud.match(/^(\d+)-/) : null;
  const parsedExpires = Number(res.data.expires_in);

  return {
    checked: true,
    valid: true,
    httpStatus: res.status,
    expiresInSec: Number.isFinite(parsedExpires) && parsedExpires >= 0 ? parsedExpires : null,
    hasGmailReadonly: hasGmailReadonlyScope(scopeStr),
    scope: scopeStr,
    aud,
    projectNumber: projectMatch ? projectMatch[1] : null,
    email: typeof res.data.email === 'string' ? res.data.email : null,
  };
}

/**
 * Verifies the active token directly against `GET users/me/profile` using `Authorization: Bearer <token>`.
 */
export async function verifyGmailProfileInBrowser(
  accessToken: string,
  fetchImpl: typeof fetch = fetch
): Promise<
  | {
      ok: true;
      status: 200;
      emailAddress: string;
      historyId: string | null;
      messagesTotal: number | null;
    }
  | {
      ok: false;
      error: BrowserGmailErrorInfo;
    }
> {
  const res = await browserFetchJson(
    `${GMAIL_API_BASE}/profile`,
    {
      method: 'GET',
      headers: { Authorization: `Bearer ${accessToken}` },
    },
    fetchImpl
  );

  if (res.ok && res.data?.emailAddress) {
    return {
      ok: true,
      status: 200,
      emailAddress: String(res.data.emailAddress),
      historyId: res.data.historyId ? String(res.data.historyId) : null,
      messagesTotal:
        typeof res.data.messagesTotal === 'number' ? res.data.messagesTotal : null,
    };
  }

  return {
    ok: false,
    error: classifyBrowserGmailError(res.status, res.data),
  };
}

async function hydrateIdsInBrowser(
  accessToken: string,
  ids: string[],
  limit: number,
  fetchImpl: typeof fetch
): Promise<BrowserScoredGmailMessage[]> {
  const cleanIds = Array.from(new Set(ids.filter((id) => SAFE_GMAIL_ID_RE.test(id)))).slice(
    0,
    limit
  );
  const items = await Promise.all(
    cleanIds.map(async (id) => {
      const detail = await browserFetchJson(
        `${GMAIL_API_BASE}/messages/${encodeURIComponent(id)}?${METADATA_HEADERS_QUERY}`,
        {
          method: 'GET',
          headers: { Authorization: `Bearer ${accessToken}` },
        },
        fetchImpl
      );
      if (!detail.ok || !detail.data) return null;
      return scoreBrowserGmailMessage(detail.data);
    })
  );

  return items
    .filter((m): m is BrowserScoredGmailMessage => Boolean(m))
    .sort((a, b) => b.internalDateMs - a.internalDateMs);
}

/**
 * Fetches inbox metadata directly from Gmail API in the browser using `Authorization: Bearer <token>`,
 * completely independent of `/api/v1/connect/gmail/status`.
 */
export async function fetchGmailInboxDirectlyInBrowser(
  accessToken: string,
  opts: { filter?: string; q?: string; pageToken?: string | null; maxResults?: number },
  fetchImpl: typeof fetch = fetch
): Promise<
  | {
      ok: true;
      status: 200;
      messages: BrowserScoredGmailMessage[];
      nextPageToken: string | null;
      unreadTotal: number;
      emailAddress: string | null;
      historyId: string | null;
    }
  | {
      ok: false;
      error: BrowserGmailErrorInfo;
    }
> {
  const maxResults = Math.min(Math.max(opts.maxResults || 18, 1), 25);
  const params = new URLSearchParams({ maxResults: String(maxResults) });

  const queryParts: string[] = [];
  if (opts.filter === 'unread') {
    params.append('labelIds', 'INBOX');
    queryParts.push('is:unread');
  } else if (opts.filter === 'starred') {
    queryParts.push('is:starred');
  } else if (opts.filter === 'important') {
    queryParts.push('is:important');
  } else {
    params.append('labelIds', 'INBOX');
  }

  if (opts.q && opts.q.trim()) {
    queryParts.push(opts.q.trim().slice(0, 120));
  }
  if (queryParts.length > 0) {
    params.set('q', queryParts.join(' '));
  }
  if (opts.pageToken) {
    params.set('pageToken', opts.pageToken);
  }

  const [profileRes, listRes] = await Promise.all([
    browserFetchJson(
      `${GMAIL_API_BASE}/profile`,
      { method: 'GET', headers: { Authorization: `Bearer ${accessToken}` } },
      fetchImpl
    ),
    browserFetchJson(
      `${GMAIL_API_BASE}/messages?${params.toString()}`,
      { method: 'GET', headers: { Authorization: `Bearer ${accessToken}` } },
      fetchImpl
    ),
  ]);

  if (!listRes.ok) {
    return {
      ok: false,
      error: classifyBrowserGmailError(listRes.status, listRes.data),
    };
  }

  const rawIds: Array<{ id: string }> = Array.isArray(listRes.data?.messages)
    ? listRes.data.messages
    : [];
  const messages = await hydrateIdsInBrowser(
    accessToken,
    rawIds.map((r) => r.id),
    maxResults,
    fetchImpl
  );

  return {
    ok: true,
    status: 200,
    messages,
    nextPageToken:
      typeof listRes.data?.nextPageToken === 'string' ? listRes.data.nextPageToken : null,
    unreadTotal: messages.filter((m) => m.isUnread).length,
    emailAddress:
      profileRes.ok && profileRes.data?.emailAddress ? String(profileRes.data.emailAddress) : null,
    historyId:
      profileRes.ok && profileRes.data?.historyId ? String(profileRes.data.historyId) : null,
  };
}

/**
 * Polls directly from the browser for newly arrived emails using `history.list` (when a cursor
 * exists) with automatic fallback to recent unread inbox messages.
 */
export async function pollGmailNewMessagesDirectlyInBrowser(
  accessToken: string,
  opts: { sinceHistoryId?: string | null; maxBatch?: number },
  fetchImpl: typeof fetch = fetch
): Promise<
  | {
      ok: true;
      messages: BrowserScoredGmailMessage[];
      historyId: string | null;
      emailAddress: string | null;
      unreadTotal: number;
    }
  | {
      ok: false;
      error: BrowserGmailErrorInfo;
    }
> {
  const maxBatch = Math.min(Math.max(opts.maxBatch || 10, 1), 15);
  const profileRes = await browserFetchJson(
    `${GMAIL_API_BASE}/profile`,
    { method: 'GET', headers: { Authorization: `Bearer ${accessToken}` } },
    fetchImpl
  );
  if (!profileRes.ok) {
    return { ok: false, error: classifyBrowserGmailError(profileRes.status, profileRes.data) };
  }

  const emailAddress = profileRes.data?.emailAddress ? String(profileRes.data.emailAddress) : null;
  let latestHistoryId = profileRes.data?.historyId ? String(profileRes.data.historyId) : null;

  if (opts.sinceHistoryId && SAFE_HISTORY_ID_RE.test(opts.sinceHistoryId)) {
    const histRes = await browserFetchJson(
      `${GMAIL_API_BASE}/history?startHistoryId=${encodeURIComponent(
        opts.sinceHistoryId
      )}&historyTypes=messageAdded&maxResults=20`,
      { method: 'GET', headers: { Authorization: `Bearer ${accessToken}` } },
      fetchImpl
    );
    if (histRes.ok) {
      if (histRes.data?.historyId) latestHistoryId = String(histRes.data.historyId);
      const addedIds: string[] = [];
      const historyList = Array.isArray(histRes.data?.history) ? histRes.data.history : [];
      for (const h of historyList) {
        const added = Array.isArray(h?.messagesAdded) ? h.messagesAdded : [];
        for (const entry of added) {
          const msgId = entry?.message?.id;
          const labels: string[] = Array.isArray(entry?.message?.labelIds)
            ? entry.message.labelIds
            : [];
          if (msgId && (!labels.length || labels.includes('INBOX'))) {
            addedIds.push(String(msgId));
          }
        }
      }
      const messages = await hydrateIdsInBrowser(accessToken, addedIds, maxBatch, fetchImpl);
      return {
        ok: true,
        messages,
        historyId: latestHistoryId,
        emailAddress,
        unreadTotal: messages.filter((m) => m.isUnread).length,
      };
    }
    if (histRes.status !== 404) {
      return { ok: false, error: classifyBrowserGmailError(histRes.status, histRes.data) };
    }
  }

  const listRes = await browserFetchJson(
    `${GMAIL_API_BASE}/messages?labelIds=INBOX&maxResults=${maxBatch}&q=${encodeURIComponent(
      'is:unread newer_than:1d'
    )}`,
    { method: 'GET', headers: { Authorization: `Bearer ${accessToken}` } },
    fetchImpl
  );
  if (!listRes.ok) {
    return { ok: false, error: classifyBrowserGmailError(listRes.status, listRes.data) };
  }

  const rawIds: Array<{ id: string }> = Array.isArray(listRes.data?.messages)
    ? listRes.data.messages
    : [];
  const messages = await hydrateIdsInBrowser(
    accessToken,
    rawIds.map((r) => r.id),
    maxBatch,
    fetchImpl
  );

  return {
    ok: true,
    messages,
    historyId: latestHistoryId,
    emailAddress,
    unreadTotal: messages.filter((m) => m.isUnread).length,
  };
}

/**
 * Fallback stateless in-memory full email loader directly in the browser when the user opens
 * an email in EmailReaderModal. Never stores bodies anywhere.
 */
export async function fetchFullGmailMessageDirectlyInBrowser(
  accessToken: string,
  messageId: string,
  fetchImpl: typeof fetch = fetch
): Promise<
  | {
      ok: true;
      message: ParsedFullGmailMessage;
      risk: EmailRiskReport;
    }
  | {
      ok: false;
      error: BrowserGmailErrorInfo;
    }
> {
  if (!SAFE_GMAIL_ID_RE.test(messageId)) {
    return {
      ok: false,
      error: {
        httpStatus: 400,
        diagnosis: 'unknown_error',
        googleReason: 'INVALID_MESSAGE_ID',
        userMessage: 'Invalid Gmail message ID.',
      },
    };
  }

  const res = await browserFetchJson(
    `${GMAIL_API_BASE}/messages/${encodeURIComponent(messageId)}?format=full`,
    { method: 'GET', headers: { Authorization: `Bearer ${accessToken}` } },
    fetchImpl
  );

  if (!res.ok || !res.data) {
    return { ok: false, error: classifyBrowserGmailError(res.status, res.data) };
  }

  const parsed = parseFullGmailMessage(res.data);
  const risk = analyzeEmailRisk({
    from: parsed.from,
    replyTo: parsed.replyTo || undefined,
    returnPath: parsed.returnPath || undefined,
    subject: parsed.subject,
    snippet: parsed.snippet,
    textBody: parsed.textBody,
    htmlBody: parsed.htmlBody,
    labelIds: parsed.labelIds,
    authenticationResults: parsed.authenticationResults || undefined,
    receivedSpf: parsed.receivedSpf || undefined,
    attachments: parsed.attachments,
    isFullAnalysis: true,
  });

  return {
    ok: true,
    message: parsed,
    risk,
  };
}

export { GMAIL_READONLY_SCOPE_URI };
