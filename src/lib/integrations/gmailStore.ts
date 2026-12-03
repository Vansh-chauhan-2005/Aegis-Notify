/**
 * App-level singleton Gmail Read-Only Sync Store.
 *
 * Mounted above all pages/tabs so navigating away from GmailInboxPanel, clicking
 * Check Status, or experiencing a transient network/5xx error NEVER loses the
 * active Gmail connection or wipes the in-memory OAuth access token.
 *
 * Token lifecycle rules:
 * - Primary copy lives in memory; mirrored to sessionStorage inside try/catch.
 * - Cleared ONLY on:
 *   1. Explicit Disconnect click
 *   2. Explicit Sign Out
 *   3. Confirmed invalid token (Google returns 401 AND one silent refresh also fails)
 *      -> transitions to `token_expired` (NEVER `disconnected`).
 * - NEVER cleared on component unmount, navigation, Firebase auth listener re-fires,
 *   network errors, timeouts, or 5xx responses.
 */

import { useSyncExternalStore } from 'react';
import { safeReadJson } from '../http/safeJson.js';
import { recordSafeDiagnostic } from '../diagnostics/safeDebugStore.js';
import type { NormalizedGmailMessage } from './realtimeHelpers.js';
import type { EmailRiskReport } from './emailThreatAnalyzer.js';
import {
  createInitialGmailSnapshot,
  transitionGmailSnapshot,
  type GmailSyncSnapshot,
} from './gmailSyncState.js';
import {
  fetchGmailInboxDirectlyInBrowser,
  inspectGoogleTokenInBrowser,
  isLikelyGoogleAccessToken,
  pollGmailNewMessagesDirectlyInBrowser,
  verifyGmailProfileInBrowser,
} from './browserGmailClient.js';

export const GMAIL_SESSION_STORAGE_KEY = 'aegis_gmail_session_token_v1';
export const GMAIL_ALERT_PREFS_STORAGE_KEY = 'aegis_gmail_alert_prefs_v1';
export const GMAIL_REQUEST_TIMEOUT_MS = 15_000;
export const DEFAULT_BROWSER_TOKEN_TTL_MS = 55 * 60 * 1000;
export const TOKEN_NEAR_EXPIRY_BUFFER_MS = 5 * 60 * 1000;
export const VERIFY_RETRY_BACKOFF_MS = [5_000, 15_000, 45_000] as const;
export const MAX_VERIFY_RETRY_ATTEMPTS = VERIFY_RETRY_BACKOFF_MS.length;

export type GmailInboxLoadState = 'idle' | 'loading' | 'loaded' | 'empty' | 'error';

export interface GmailInboxErrorInfo {
  httpStatus?: number;
  reason: string;
  message: string;
  isAuthError?: boolean;
}

export interface GmailInboxItem extends NormalizedGmailMessage {
  syncedToFeed?: boolean;
  risk?: EmailRiskReport;
}

export interface GmailToastAlert {
  id: string;
  gmailMessageId: string;
  from: string;
  subject: string;
  snippet: string;
  riskLevel: EmailRiskReport['riskLevel'];
  riskLabel: string;
  riskReasons: string[];
  createdAtMs: number;
}

export interface GmailAlertPreferences {
  enabled: boolean;
  soundEnabled: boolean;
}

export interface GmailStatusPayload {
  status: string;
  statusLabel: string;
  connected: boolean;
  tokenSource: 'server_pkce' | 'browser_session' | 'none';
  oauthServerConfigured: boolean;
  missingSecrets: string[];
  redirectUri: string;
  scope: string;
  email: string | null;
  historyId?: string | null;
  transient?: boolean;
  httpStatus?: number;
  googleReason?: string;
  googleStatus?: string;
  message: string;
  consoleAction?: string;
}

export interface GmailStoreState {
  snapshot: GmailSyncSnapshot;
  accessToken: string | null;
  expiresAtMs: number | null;
  messages: GmailInboxItem[];
  inboxState: GmailInboxLoadState;
  inboxError: GmailInboxErrorInfo | null;
  nextPageToken: string | null;
  unreadTotal: number;
  syncedCount: number;
  lastHistoryId: string | null;
  seenMessageIds: string[];
  toastAlerts: GmailToastAlert[];
  alertPrefs: GmailAlertPreferences;
  checkingStatus: boolean;
  loadingList: boolean;
  loadingMore: boolean;
  syncing: boolean;
  backoffUntilMs: number;
  consecutiveErrors: number;
  lastPolledAtMs: number | null;
}

export type TokenClearReason =
  | 'explicit_disconnect'
  | 'explicit_sign_out'
  | 'confirmed_401_after_refresh'
  | 'transient_network_error'
  | 'server_5xx'
  | 'timeout'
  | 'rate_limited_429'
  | 'component_unmount'
  | 'auth_listener_refire';

/**
 * Pure policy function defining the ONLY reasons a Gmail access token may be cleared.
 */
export function shouldClearTokenOnFailure(reason: TokenClearReason): boolean {
  return (
    reason === 'explicit_disconnect' ||
    reason === 'explicit_sign_out' ||
    reason === 'confirmed_401_after_refresh'
  );
}

/**
 * Returns true if the stored token expiry is within `bufferMs` of expiring (or already past).
 */
export function isTokenNearExpiry(
  expiresAtMs: number | null | undefined,
  nowMs: number = Date.now(),
  bufferMs: number = TOKEN_NEAR_EXPIRY_BUFFER_MS
): boolean {
  if (!expiresAtMs || !Number.isFinite(expiresAtMs)) return false;
  return nowMs >= expiresAtMs - bufferMs;
}

/**
 * Pure deduplication helper for incoming Gmail alerts keyed strictly by Gmail message id.
 */
export function dedupeNewGmailMessages<T extends { id: string }>(
  incoming: T[],
  seenIds: Iterable<string>
): { fresh: T[]; nextSeenIds: string[] } {
  const seen = new Set<string>(seenIds);
  const fresh: T[] = [];
  for (const msg of incoming) {
    if (!msg?.id || seen.has(msg.id)) continue;
    seen.add(msg.id);
    fresh.push(msg);
  }
  // Cap seen set to last 500 IDs to prevent unbounded memory growth
  const arr = Array.from(seen);
  const nextSeenIds = arr.length > 500 ? arr.slice(arr.length - 500) : arr;
  return { fresh, nextSeenIds };
}

function readSessionStorageToken(): {
  accessToken: string;
  email: string | null;
  expiresAtMs: number;
} | null {
  if (typeof window === 'undefined') return null;
  try {
    const raw = window.sessionStorage.getItem(GMAIL_SESSION_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    const token = typeof parsed?.accessToken === 'string' ? parsed.accessToken.trim() : '';
    const connectedAt = typeof parsed?.connectedAt === 'number' ? parsed.connectedAt : 0;
    const expiresAtMs =
      typeof parsed?.expiresAtMs === 'number'
        ? parsed.expiresAtMs
        : connectedAt > 0
        ? connectedAt + DEFAULT_BROWSER_TOKEN_TTL_MS
        : 0;

    if (token.length >= 16 && expiresAtMs > Date.now()) {
      return {
        accessToken: token,
        email: typeof parsed?.email === 'string' ? parsed.email : null,
        expiresAtMs,
      };
    }
    window.sessionStorage.removeItem(GMAIL_SESSION_STORAGE_KEY);
  } catch {
    // Preview iframes or private mode may block sessionStorage; in-memory copy still works
  }
  return null;
}

function writeSessionStorageToken(
  token: string | null,
  email: string | null,
  expiresAtMs: number | null
): void {
  if (typeof window === 'undefined') return;
  try {
    if (token) {
      window.sessionStorage.setItem(
        GMAIL_SESSION_STORAGE_KEY,
        JSON.stringify({
          accessToken: token,
          email,
          connectedAt: Date.now(),
          expiresAtMs: expiresAtMs || Date.now() + DEFAULT_BROWSER_TOKEN_TTL_MS,
        })
      );
    } else {
      window.sessionStorage.removeItem(GMAIL_SESSION_STORAGE_KEY);
    }
  } catch {
    // Ignore storage restrictions
  }
}

function readAlertPrefs(): GmailAlertPreferences {
  if (typeof window === 'undefined') return { enabled: true, soundEnabled: false };
  try {
    const raw = window.localStorage.getItem(GMAIL_ALERT_PREFS_STORAGE_KEY);
    if (!raw) return { enabled: true, soundEnabled: false };
    const parsed = JSON.parse(raw);
    return {
      enabled: parsed?.enabled !== false,
      soundEnabled: Boolean(parsed?.soundEnabled),
    };
  } catch {
    return { enabled: true, soundEnabled: false };
  }
}

function writeAlertPrefs(prefs: GmailAlertPreferences): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(GMAIL_ALERT_PREFS_STORAGE_KEY, JSON.stringify(prefs));
  } catch {
    // Ignore storage restrictions
  }
}

function playSubtleAlertChime(isHighRisk: boolean): void {
  if (typeof window === 'undefined') return;
  try {
    const AudioCtx = (window as any).AudioContext || (window as any).webkitAudioContext;
    if (!AudioCtx) return;
    const ctx = new AudioCtx();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = isHighRisk ? 'triangle' : 'sine';
    osc.frequency.setValueAtTime(isHighRisk ? 780 : 587.33, ctx.currentTime);
    if (isHighRisk) {
      osc.frequency.setValueAtTime(520, ctx.currentTime + 0.12);
    }
    gain.gain.setValueAtTime(0.06, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.28);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.3);
  } catch {
    // Ignore autoplay/audio restrictions
  }
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs: number = GMAIL_REQUEST_TIMEOUT_MS,
  fetchImpl: typeof fetch = fetch
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchImpl(url, { ...init, signal: controller.signal });
  } catch (err: any) {
    if (err?.name === 'AbortError') {
      throw Object.assign(
        new Error(`Gmail request timed out after ${Math.round(timeoutMs / 1000)}s.`),
        { isTimeout: true, httpStatus: 504 }
      );
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

export interface CreateGmailStoreDeps {
  fetchImpl?: typeof fetch;
  getAegisJwt?: () => string;
  onOpenEmailFromNotification?: (messageId: string) => void;
  persistToSessionStorage?: boolean;
  now?: () => number;
  enableRetryTimers?: boolean;
}

export function createGmailStoreInstance(deps: CreateGmailStoreDeps = {}) {
  const fetchImpl = deps.fetchImpl || (typeof fetch !== 'undefined' ? fetch.bind(globalThis) : undefined);
  const persistStorage = deps.persistToSessionStorage ?? true;
  const nowFn = deps.now || (() => Date.now());
  const enableRetryTimers = deps.enableRetryTimers ?? (typeof window !== 'undefined');
  const getAegisJwt =
    deps.getAegisJwt ||
    (() => {
      if (typeof window === 'undefined') return '';
      try {
        return window.localStorage.getItem('aegis_auth_token') || '';
      } catch {
        return '';
      }
    });

  const restored = persistStorage ? readSessionStorageToken() : null;
  const initialSnap = createInitialGmailSnapshot(Boolean(restored?.accessToken), restored?.email ?? null);
  if (restored?.expiresAtMs) {
    initialSnap.expiresAtMs = restored.expiresAtMs;
  }

  let state: GmailStoreState = {
    snapshot: initialSnap,
    accessToken: restored?.accessToken ?? null,
    expiresAtMs: restored?.expiresAtMs ?? null,
    messages: [],
    inboxState: 'idle',
    inboxError: null,
    nextPageToken: null,
    unreadTotal: 0,
    syncedCount: 0,
    lastHistoryId: null,
    seenMessageIds: [],
    toastAlerts: [],
    alertPrefs: persistStorage ? readAlertPrefs() : { enabled: true, soundEnabled: false },
    checkingStatus: false,
    loadingList: false,
    loadingMore: false,
    syncing: false,
    backoffUntilMs: 0,
    consecutiveErrors: 0,
    lastPolledAtMs: null,
  };

  let retryTimerId: ReturnType<typeof setTimeout> | null = null;
  const clearScheduledRetry = () => {
    if (retryTimerId !== null) {
      clearTimeout(retryTimerId);
      retryTimerId = null;
    }
  };

  let openEmailCallback: ((messageId: string) => void) | null =
    deps.onOpenEmailFromNotification || null;
  let feedSyncedCallback: (() => void) | null = null;
  const listeners = new Set<() => void>();

  const emit = () => {
    for (const l of listeners) {
      try {
        l();
      } catch {
        // Ignore subscriber error
      }
    }
  };

  const setState = (patch: Partial<GmailStoreState> | ((prev: GmailStoreState) => GmailStoreState)) => {
    state = typeof patch === 'function' ? patch(state) : { ...state, ...patch };
    emit();
  };

  const getState = () => state;

  const subscribe = (listener: () => void) => {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  };

  const setNotificationOpenHandler = (cb: ((messageId: string) => void) | null) => {
    openEmailCallback = cb;
  };

  const setFeedSyncedHandler = (cb: (() => void) | null) => {
    feedSyncedCallback = cb;
  };

  const buildHeaders = (tokenOverride?: string | null): Record<string, string> => {
    const jwt = getAegisJwt();
    const gToken = tokenOverride !== undefined ? tokenOverride || '' : state.accessToken || '';
    return {
      ...(jwt ? { Authorization: `Bearer ${jwt}` } : {}),
      ...(gToken ? { 'X-Google-Access-Token': gToken } : {}),
      'Content-Type': 'application/json',
    };
  };

  /**
   * Stores a freshly acquired browser popup OAuth token in memory (+ sessionStorage mirror),
   * replacing any previous token everywhere and clearing stale errors/retry timers.
   */
  const setBrowserToken = (
    token: string,
    email: string | null,
    expiresAtMs: number = nowFn() + DEFAULT_BROWSER_TOKEN_TTL_MS
  ) => {
    const cleanToken = String(token || '').trim();
    if (!isLikelyGoogleAccessToken(cleanToken)) {
      return;
    }
    clearScheduledRetry();
    if (persistStorage) {
      writeSessionStorageToken(cleanToken, email, expiresAtMs);
    }
    setState((prev) => ({
      ...prev,
      accessToken: cleanToken,
      expiresAtMs,
      inboxError: null,
      consecutiveErrors: 0,
      backoffUntilMs: 0,
      snapshot: transitionGmailSnapshot(prev.snapshot, {
        state: 'verifying',
        email: email || prev.snapshot.email,
        tokenSource: 'browser_session',
        expiresAtMs,
        nonBlockingNotice: null,
        statusMessage: `Verifying Gmail API access for ${email || 'Gmail'}...`,
      }),
    }));
  };

  const setSnapshotTransition = (next: Partial<GmailSyncSnapshot> & { state: GmailSyncSnapshot['state'] }) => {
    setState((prev) => ({
      ...prev,
      snapshot: transitionGmailSnapshot(prev.snapshot, next),
    }));
  };

  const clearTokenInternal = (reason: TokenClearReason) => {
    if (!shouldClearTokenOnFailure(reason)) return;
    clearScheduledRetry();
    if (persistStorage) {
      writeSessionStorageToken(null, null, null);
    }
    setState((prev) => ({
      ...prev,
      accessToken: null,
      expiresAtMs: null,
    }));
  };

  /**
   * Preserves last known good connected state on transient errors (network, timeout, 5xx, 429)
   * with bounded retry backoff (5s, 15s, 45s — stops after 3 attempts with "tap Retry").
   */
  const handleTransientFailure = (
    noticeText: string,
    fallbackErrorState?: {
      httpStatus?: number;
      googleReason?: string;
      errorMessage: string;
    },
    opts?: { scheduleAutoRetry?: boolean }
  ) => {
    clearScheduledRetry();
    const nextErrCount = Math.min(state.consecutiveErrors + 1, MAX_VERIFY_RETRY_ATTEMPTS + 1);
    const attemptIdx = Math.min(state.consecutiveErrors, VERIFY_RETRY_BACKOFF_MS.length - 1);
    const delayMs = VERIFY_RETRY_BACKOFF_MS[attemptIdx];
    const retriesExhausted = nextErrCount > MAX_VERIFY_RETRY_ATTEMPTS;
    const httpStatus = fallbackErrorState?.httpStatus;
    const reason = fallbackErrorState?.googleReason || (httpStatus ? `HTTP_${httpStatus}` : 'NETWORK_ERROR');
    const statusTag = httpStatus ? `HTTP ${httpStatus} · ${reason}` : reason;

    const formattedNotice = retriesExhausted
      ? `Could not verify (${statusTag}) — tap Retry`
      : `${noticeText} (${statusTag}, retry ${nextErrCount}/${MAX_VERIFY_RETRY_ATTEMPTS})`;

    const wasConnected =
      state.snapshot.state === 'connected' ||
      (Boolean(state.accessToken) && !isTokenNearExpiry(state.expiresAtMs, nowFn(), 0));

    if (wasConnected) {
      setState((prev) => ({
        ...prev,
        consecutiveErrors: nextErrCount,
        backoffUntilMs: nowFn() + delayMs,
        snapshot: transitionGmailSnapshot(prev.snapshot, {
          state: 'connected',
          nonBlockingNotice: formattedNotice,
          noticeHttpStatus: httpStatus,
          noticeReason: reason,
          retryCount: Math.min(nextErrCount, MAX_VERIFY_RETRY_ATTEMPTS),
          retriesExhausted,
        }),
      }));

      if (enableRetryTimers && !retriesExhausted && opts?.scheduleAutoRetry !== false) {
        retryTimerId = setTimeout(() => {
          retryTimerId = null;
          void checkStatus({ quiet: true, isAutoRetry: true });
        }, delayMs);
      }
      return;
    }

    if (fallbackErrorState) {
      setState((prev) => ({
        ...prev,
        consecutiveErrors: nextErrCount,
        backoffUntilMs: nowFn() + delayMs,
        snapshot: transitionGmailSnapshot(prev.snapshot, {
          state: 'error',
          httpStatus: fallbackErrorState.httpStatus,
          googleReason: fallbackErrorState.googleReason,
          errorMessage: fallbackErrorState.errorMessage,
        }),
      }));
    }
  };

  const markTokenExpiredCleanly = (opts?: {
    email?: string | null;
    tokenSource?: 'server_pkce' | 'browser_session' | 'none';
    oauthServerConfigured?: boolean;
    redirectUri?: string;
    httpStatus?: number;
    googleReason?: string;
    errorMessage?: string;
    consoleAction?: string;
    setInboxError?: boolean;
  }) => {
    clearTokenInternal('confirmed_401_after_refresh');
    setState((prev) => ({
      ...prev,
      inboxState: opts?.setInboxError ? 'error' : prev.inboxState,
      inboxError: opts?.setInboxError
        ? {
            httpStatus: opts?.httpStatus || 401,
            reason:
              opts?.googleReason && opts.googleReason !== 'disconnected'
                ? opts.googleReason
                : 'token_expired',
            message: 'Session expired — click Reconnect Gmail to continue.',
            isAuthError: true,
          }
        : prev.inboxError,
      snapshot: transitionGmailSnapshot(prev.snapshot, {
        state: 'token_expired',
        email: opts?.email !== undefined ? opts.email : prev.snapshot.email,
        tokenSource: opts?.tokenSource ?? prev.snapshot.tokenSource,
        oauthServerConfigured:
          opts?.oauthServerConfigured !== undefined
            ? opts.oauthServerConfigured
            : prev.snapshot.oauthServerConfigured,
        redirectUri: opts?.redirectUri || prev.snapshot.redirectUri,
        httpStatus: opts?.httpStatus || 401,
        googleReason: opts?.googleReason || 'token_expired',
        errorMessage:
          opts?.errorMessage || 'Session expired — click Reconnect Gmail to continue.',
        consoleAction: opts?.consoleAction,
      }),
    }));
  };

  const applyStatusPayload = (
    st: GmailStatusPayload,
    opts?: { preserveSuccessMsg?: string | null; quiet?: boolean }
  ) => {
    if (st.connected) {
      clearScheduledRetry();
      setState((prev) => ({
        ...prev,
        consecutiveErrors: 0,
        backoffUntilMs: 0,
        lastHistoryId: st.historyId || prev.lastHistoryId,
        snapshot: transitionGmailSnapshot(prev.snapshot, {
          state: 'connected',
          email: st.email || prev.snapshot.email,
          tokenSource: st.tokenSource,
          oauthServerConfigured: st.oauthServerConfigured,
          redirectUri: st.redirectUri || prev.snapshot.redirectUri,
          lastVerifiedAtMs: nowFn(),
          nonBlockingNotice: null,
          statusMessage:
            opts?.preserveSuccessMsg !== undefined
              ? opts.preserveSuccessMsg
              : opts?.quiet
              ? prev.snapshot.statusMessage
              : prev.snapshot.statusMessage ?? null,
        }),
      }));
      return;
    }

    // Transient server/Google 5xx/429 inside status payload -> NEVER drop a connected session!
    if (st.transient || st.status === 'rate_limited' || (st.httpStatus && st.httpStatus >= 500)) {
      handleTransientFailure(
        st.status === 'rate_limited'
          ? 'Gmail rate limit reached — keeping your session active'
          : 'Could not verify Gmail status right now',
        {
          httpStatus: st.httpStatus || 503,
          googleReason: st.googleReason || st.status || 'TRANSIENT_ERROR',
          errorMessage: st.message || 'Temporary error verifying Gmail status.',
        }
      );
      return;
    }

    if (st.status === 'token_expired' || st.httpStatus === 401) {
      markTokenExpiredCleanly({
        email: st.email || state.snapshot.email,
        tokenSource: st.tokenSource,
        oauthServerConfigured: st.oauthServerConfigured,
        redirectUri: st.redirectUri || state.snapshot.redirectUri,
        httpStatus: st.httpStatus || 401,
        googleReason: st.googleReason || 'token_expired',
        errorMessage: st.message || 'Session expired — click Reconnect Gmail to continue.',
        consoleAction: st.consoleAction,
      });
      recordSafeDiagnostic({
        subsystem: 'gmail_api',
        code: String(st.googleReason || 'token_expired'),
        httpStatus: st.httpStatus || 401,
        summary: st.message,
        hint: st.consoleAction,
      });
      return;
    }

    if (st.status === 'disconnected' && (!st.httpStatus || st.httpStatus < 400)) {
      // Only transition to disconnected if we genuinely have no browser token in memory
      if (state.accessToken) {
        handleTransientFailure('Could not verify Gmail session with server', {
          httpStatus: st.httpStatus || 503,
          googleReason: 'SERVER_STATUS_UNAVAILABLE',
          errorMessage: 'Server status check could not read browser session.',
        });
        return;
      }
      clearScheduledRetry();
      setState((prev) => ({
        ...prev,
        snapshot: transitionGmailSnapshot(prev.snapshot, {
          state: 'disconnected',
          oauthServerConfigured: st.oauthServerConfigured,
          redirectUri: st.redirectUri || prev.snapshot.redirectUri,
          statusMessage: opts?.preserveSuccessMsg ?? null,
          errorMessage: null,
        }),
      }));
      return;
    }

    // Confirmed 403 / scope_missing / api_not_enabled / not_test_user
    clearScheduledRetry();
    setState((prev) => ({
      ...prev,
      snapshot: transitionGmailSnapshot(prev.snapshot, {
        state: 'error',
        email: st.email || prev.snapshot.email,
        tokenSource: st.tokenSource,
        oauthServerConfigured: st.oauthServerConfigured,
        redirectUri: st.redirectUri || prev.snapshot.redirectUri,
        errorMessage: st.message || 'Gmail API verification failed.',
        httpStatus: st.httpStatus,
        googleReason: st.googleReason || st.status,
        consoleAction: st.consoleAction,
      }),
    }));
    recordSafeDiagnostic({
      subsystem: 'gmail_api',
      code: String(st.googleReason || st.status || `HTTP_${st.httpStatus || 500}`),
      httpStatus: st.httpStatus,
      summary: st.message,
      hint: st.consoleAction,
    });
  };

  /**
   * Attempts ONE silent refresh via the backend (uses server PKCE refresh token if stored).
   * Does NOT clear the browser token until the refresh attempt itself fails on a confirmed 401.
   */
  const tryOneSilentRefresh = async (): Promise<GmailStatusPayload | null> => {
    if (!fetchImpl) return null;
    try {
      const res = await fetchWithTimeout(
        '/api/v1/connect/gmail/status?refresh=1',
        { headers: buildHeaders(null) },
        GMAIL_REQUEST_TIMEOUT_MS,
        fetchImpl
      );
      const json = await safeReadJson(res);
      if (res.ok && json?.success && json?.data) {
        const st = json.data as GmailStatusPayload;
        if (st.connected) {
          applyStatusPayload(st, { preserveSuccessMsg: 'Gmail session refreshed automatically.' });
          return st;
        }
      }
    } catch {
      // Silent refresh failed; caller decides whether to keep last known good state or set token_expired
    }
    return null;
  };

  /**
   * Verifies a browser OAuth token directly against Google Gmail API (`users/me/profile`)
   * using `Authorization: Bearer <token>`. Used as authoritative fallback whenever server
   * status verification fails for a non-401 reason or when a reverse proxy strips custom headers.
   */
  const verifyDirectlyInBrowser = async (
    accessToken: string,
    opts?: {
      allowSilentRefresh?: boolean;
      preserveSuccessMsg?: string | null;
      quiet?: boolean;
      serverMeta?: { oauthServerConfigured?: boolean; redirectUri?: string };
    }
  ): Promise<GmailStatusPayload | null> => {
    if (!fetchImpl) return null;
    const profileRes = await verifyGmailProfileInBrowser(accessToken, fetchImpl);

    if (profileRes.ok) {
      const tokenInfo = await inspectGoogleTokenInBrowser(accessToken, fetchImpl).catch(() => null);
      if (tokenInfo?.checked && tokenInfo.valid && !tokenInfo.hasGmailReadonly) {
        clearScheduledRetry();
        const errPayload: GmailStatusPayload = {
          status: 'scope_missing',
          statusLabel: 'Scope Missing (403)',
          connected: false,
          tokenSource: 'browser_session',
          oauthServerConfigured:
            opts?.serverMeta?.oauthServerConfigured ?? state.snapshot.oauthServerConfigured,
          missingSecrets: [],
          redirectUri: opts?.serverMeta?.redirectUri || state.snapshot.redirectUri,
          scope: tokenInfo.scope || '',
          email: tokenInfo.email || profileRes.emailAddress,
          httpStatus: 403,
          googleReason: 'scope_missing',
          message:
            'Google sign-in succeeded, but the read-only Gmail permission (gmail.readonly) was not granted. Click Reconnect Gmail and check the Gmail access box.',
          consoleAction:
            'Ensure https://www.googleapis.com/auth/gmail.readonly is added under Google Auth Platform -> Data Access.',
        };
        applyStatusPayload(errPayload, opts);
        return errPayload;
      }

      const nextExpiresAtMs =
        tokenInfo?.expiresInSec && tokenInfo.expiresInSec > 0
          ? nowFn() + tokenInfo.expiresInSec * 1000
          : state.expiresAtMs;
      if (nextExpiresAtMs && nextExpiresAtMs !== state.expiresAtMs) {
        if (persistStorage) {
          writeSessionStorageToken(accessToken, profileRes.emailAddress, nextExpiresAtMs);
        }
        setState({ expiresAtMs: nextExpiresAtMs });
      }

      const okPayload: GmailStatusPayload = {
        status: 'connected',
        statusLabel: 'Connected (Read-Only)',
        connected: true,
        tokenSource: 'browser_session',
        oauthServerConfigured:
          opts?.serverMeta?.oauthServerConfigured ?? state.snapshot.oauthServerConfigured,
        missingSecrets: [],
        redirectUri: opts?.serverMeta?.redirectUri || state.snapshot.redirectUri,
        scope: tokenInfo?.scope || 'https://www.googleapis.com/auth/gmail.readonly',
        email: profileRes.emailAddress,
        historyId: profileRes.historyId,
        message: `Connected to ${profileRes.emailAddress} with least-privilege read-only access.`,
      };
      applyStatusPayload(okPayload, opts);
      return okPayload;
    }

    const err = profileRes.error;
    if (err.httpStatus === 401 || err.diagnosis === 'token_expired') {
      if (opts?.allowSilentRefresh !== false) {
        const refreshed = await tryOneSilentRefresh();
        if (refreshed?.connected) return refreshed;
      }
      markTokenExpiredCleanly({
        tokenSource: 'browser_session',
        oauthServerConfigured:
          opts?.serverMeta?.oauthServerConfigured ?? state.snapshot.oauthServerConfigured,
        redirectUri: opts?.serverMeta?.redirectUri || state.snapshot.redirectUri,
        httpStatus: 401,
        googleReason: err.googleReason || 'token_expired',
        errorMessage: err.userMessage,
        consoleAction: err.consoleAction,
      });
      return null;
    }

    if (
      err.httpStatus === 403 ||
      err.diagnosis === 'scope_missing' ||
      err.diagnosis === 'api_not_enabled' ||
      err.diagnosis === 'not_test_user'
    ) {
      clearScheduledRetry();
      setState((prev) => ({
        ...prev,
        snapshot: transitionGmailSnapshot(prev.snapshot, {
          state: 'error',
          tokenSource: 'browser_session',
          oauthServerConfigured:
            opts?.serverMeta?.oauthServerConfigured ?? prev.snapshot.oauthServerConfigured,
          redirectUri: opts?.serverMeta?.redirectUri || prev.snapshot.redirectUri,
          httpStatus: err.httpStatus,
          googleReason: err.googleReason,
          errorMessage: err.userMessage,
          consoleAction: err.consoleAction,
        }),
      }));
      return null;
    }

    // Transient 429 / 5xx / network error
    handleTransientFailure('Could not verify Gmail status', {
      httpStatus: err.httpStatus || 503,
      googleReason: err.googleReason || 'NETWORK_ERROR',
      errorMessage: err.userMessage,
    });
    return null;
  };

  const checkStatus = async (opts?: {
    tokenOverride?: string | null;
    allowSilentRefresh?: boolean;
    preserveSuccessMsg?: string | null;
    quiet?: boolean;
    isAutoRetry?: boolean;
  }): Promise<GmailStatusPayload | null> => {
    if (!fetchImpl) return null;
    const effectiveToken =
      opts?.tokenOverride !== undefined ? opts.tokenOverride : state.accessToken;

    // Manual retry resets the bounded 3-attempt counter so user can always retry cleanly
    if (!opts?.isAutoRetry && state.snapshot.retriesExhausted) {
      clearScheduledRetry();
      setState({ consecutiveErrors: 0, backoffUntilMs: 0 });
    }

    // If browser token is near expiry (< 5 min left), proactively try 1 silent refresh first
    if (
      effectiveToken &&
      opts?.allowSilentRefresh !== false &&
      isTokenNearExpiry(state.expiresAtMs, nowFn())
    ) {
      const refreshed = await tryOneSilentRefresh();
      if (refreshed?.connected) {
        return refreshed;
      }
      // If token is already past its expiry time and silent refresh failed, mark token_expired cleanly
      if (state.expiresAtMs && nowFn() >= state.expiresAtMs) {
        markTokenExpiredCleanly({
          tokenSource: 'browser_session',
          httpStatus: 401,
          googleReason: 'token_expired',
          errorMessage: 'Session expired — click Reconnect Gmail to continue.',
        });
        return null;
      }
    }

    if (!opts?.quiet) {
      setState({ checkingStatus: true });
    }

    try {
      const res = await fetchWithTimeout(
        '/api/v1/connect/gmail/status',
        { headers: buildHeaders(effectiveToken) },
        GMAIL_REQUEST_TIMEOUT_MS,
        fetchImpl
      );
      const json = await safeReadJson(res);

      // 5xx or 429 from server -> if we have a browser token, verify directly with Google first!
      if (res.status >= 500 || res.status === 429) {
        if (effectiveToken) {
          return await verifyDirectlyInBrowser(effectiveToken, {
            allowSilentRefresh: opts?.allowSilentRefresh,
            preserveSuccessMsg: opts?.preserveSuccessMsg,
            quiet: opts?.quiet,
          });
        }
        handleTransientFailure(
          res.status === 429 ? 'Gmail rate limit reached' : 'Could not verify Gmail status',
          {
            httpStatus: res.status,
            googleReason: json?.googleReason || `HTTP_${res.status}`,
            errorMessage: json?.message || `Temporary server error (HTTP ${res.status}).`,
          }
        );
        return null;
      }

      if (res.status === 401) {
        // If server returned 401 because it didn't see our browser token, verify directly with Google!
        if (effectiveToken && json?.diagnosis === 'disconnected') {
          return await verifyDirectlyInBrowser(effectiveToken, {
            allowSilentRefresh: opts?.allowSilentRefresh,
            preserveSuccessMsg: opts?.preserveSuccessMsg,
            quiet: opts?.quiet,
          });
        }
        if (opts?.allowSilentRefresh !== false) {
          const refreshed = await tryOneSilentRefresh();
          if (refreshed?.connected) return refreshed;
        }
        markTokenExpiredCleanly({
          httpStatus: 401,
          googleReason: json?.googleReason || json?.diagnosis || 'token_expired',
          errorMessage: json?.message || 'Session expired — click Reconnect Gmail to continue.',
        });
        return null;
      }

      if (res.ok && json?.success && json?.data) {
        const st = json.data as GmailStatusPayload;

        // CRITICAL FIX: If server returned `disconnected` even though the browser holds an access token
        // (e.g. proxy stripped custom X-Google-Access-Token header), verify directly against Google Gmail API!
        if (st.status === 'disconnected' && effectiveToken) {
          return await verifyDirectlyInBrowser(effectiveToken, {
            allowSilentRefresh: opts?.allowSilentRefresh,
            preserveSuccessMsg: opts?.preserveSuccessMsg,
            quiet: opts?.quiet,
            serverMeta: {
              oauthServerConfigured: st.oauthServerConfigured,
              redirectUri: st.redirectUri,
            },
          });
        }

        if (
          (st.status === 'token_expired' || st.httpStatus === 401) &&
          opts?.allowSilentRefresh !== false
        ) {
          const refreshed = await tryOneSilentRefresh();
          if (refreshed?.connected) return refreshed;
        }
        applyStatusPayload(st, {
          preserveSuccessMsg: opts?.preserveSuccessMsg,
          quiet: opts?.quiet,
        });
        return st;
      }

      if (effectiveToken) {
        return await verifyDirectlyInBrowser(effectiveToken, {
          allowSilentRefresh: opts?.allowSilentRefresh,
          preserveSuccessMsg: opts?.preserveSuccessMsg,
          quiet: opts?.quiet,
        });
      }

      handleTransientFailure('Could not verify Gmail status', {
        httpStatus: res.status,
        googleReason: json?.googleReason || json?.error || `HTTP_${res.status}`,
        errorMessage: json?.message || `Unable to check Gmail status (HTTP ${res.status}).`,
      });
      return null;
    } catch (err: any) {
      if (effectiveToken) {
        return await verifyDirectlyInBrowser(effectiveToken, {
          allowSilentRefresh: opts?.allowSilentRefresh,
          preserveSuccessMsg: opts?.preserveSuccessMsg,
          quiet: opts?.quiet,
        });
      }
      handleTransientFailure(
        err?.isTimeout ? 'Gmail status check timed out' : 'Could not reach Gmail',
        {
          httpStatus: err?.httpStatus || 503,
          googleReason: err?.isTimeout ? 'TIMEOUT' : 'NETWORK_ERROR',
          errorMessage: err?.message || 'Could not reach the Gmail status endpoint.',
        }
      );
      return null;
    } finally {
      if (!opts?.quiet) {
        setState({ checkingStatus: false });
      }
    }
  };

  const emitAlertsForNewEmails = (freshMessages: GmailInboxItem[]) => {
    if (!state.alertPrefs.enabled || freshMessages.length === 0) return;

    const newToasts: GmailToastAlert[] = freshMessages.slice(0, 4).map((m) => ({
      id: `toast_${m.id}_${nowFn().toString(36)}`,
      gmailMessageId: m.id,
      from: m.from,
      subject: m.subject,
      snippet: m.snippet,
      riskLevel: m.risk?.riskLevel || 'NO_WARNING_SIGNS',
      riskLabel: m.risk?.riskLabel || 'No warning signs found',
      riskReasons: (m.risk?.reasons || []).slice(0, 3).map((r) => r.title),
      createdAtMs: nowFn(),
    }));

    setState((prev) => ({
      ...prev,
      toastAlerts: [...newToasts, ...prev.toastAlerts].slice(0, 6),
    }));

    const hasHighRisk = newToasts.some((t) => t.riskLevel === 'HIGH');
    if (state.alertPrefs.soundEnabled) {
      playSubtleAlertChime(hasHighRisk);
    }

    // Desktop notification ONLY if user already granted permission via the explicit button
    if (
      typeof window !== 'undefined' &&
      'Notification' in window &&
      window.Notification.permission === 'granted'
    ) {
      for (const toast of newToasts.slice(0, 2)) {
        try {
          const title =
            toast.riskLevel === 'HIGH'
              ? `HIGH RISK Email: ${toast.subject}`
              : `New Email · ${toast.from}`;
          const body =
            toast.riskLevel === 'HIGH' && toast.riskReasons.length > 0
              ? `Warning: ${toast.riskReasons.join('; ')} — ${toast.snippet}`
              : `${toast.subject}${toast.snippet ? ` — ${toast.snippet}` : ''}`;
          const notif = new window.Notification(title, {
            body: body.slice(0, 180),
            tag: `aegis_gmail_${toast.gmailMessageId}`,
          });
          notif.onclick = () => {
            try {
              window.focus();
            } catch {
              // ignore
            }
            openEmailCallback?.(toast.gmailMessageId);
            notif.close();
          };
        } catch {
          // Ignore browser Notification restrictions
        }
      }
    }
  };

  const loadInbox = async (opts?: {
    filter?: string;
    q?: string;
    pageToken?: string | null;
    append?: boolean;
    maxResults?: number;
    tokenOverride?: string | null;
    hasRetriedAuth?: boolean;
  }): Promise<boolean> => {
    if (!fetchImpl) return false;
    const effectiveToken =
      opts?.tokenOverride !== undefined ? opts.tokenOverride : state.accessToken;

    if (!effectiveToken && state.snapshot.tokenSource !== 'server_pkce') {
      return false;
    }

    // Proactive silent refresh if browser token is near expiry (< 5 min)
    if (
      effectiveToken &&
      !opts?.hasRetriedAuth &&
      isTokenNearExpiry(state.expiresAtMs, nowFn())
    ) {
      const refreshed = await tryOneSilentRefresh();
      if (refreshed?.connected) {
        return await loadInbox({ ...opts, tokenOverride: null, hasRetriedAuth: true });
      }
      if (state.expiresAtMs && nowFn() >= state.expiresAtMs) {
        markTokenExpiredCleanly({
          tokenSource: 'browser_session',
          httpStatus: 401,
          googleReason: 'token_expired',
          errorMessage: 'Session expired — click Reconnect Gmail to continue.',
          setInboxError: true,
        });
        return false;
      }
    }

    if (opts?.append) {
      setState({ loadingMore: true });
    } else {
      setState({
        loadingList: true,
        inboxState: 'loading',
        inboxError: null,
      });
    }

    try {
      // PRIMARY PATH FOR BROWSER SESSION: Load directly from Gmail API with Authorization: Bearer <token>,
      // completely independent of /api/v1/connect/gmail/status!
      if (effectiveToken) {
        const direct = await fetchGmailInboxDirectlyInBrowser(
          effectiveToken,
          {
            filter: opts?.filter || 'all',
            q: opts?.q,
            pageToken: opts?.pageToken,
            maxResults: opts?.maxResults || 18,
          },
          fetchImpl
        );

        if (direct.ok) {
          clearScheduledRetry();
          const fetched: GmailInboxItem[] = direct.messages;
          const mergedMessages = opts?.append
            ? [
                ...state.messages,
                ...fetched.filter((m) => !state.messages.some((existing) => existing.id === m.id)),
              ]
            : fetched;

          const seededSeen = Array.from(
            new Set([...state.seenMessageIds, ...fetched.map((m) => m.id)])
          ).slice(-500);

          setState((prev) => ({
            ...prev,
            messages: mergedMessages,
            inboxState: mergedMessages.length > 0 ? 'loaded' : 'empty',
            inboxError: null,
            nextPageToken: direct.nextPageToken,
            unreadTotal: direct.unreadTotal,
            lastHistoryId: direct.historyId || prev.lastHistoryId,
            seenMessageIds: seededSeen,
            consecutiveErrors: 0,
            backoffUntilMs: 0,
            snapshot: transitionGmailSnapshot(prev.snapshot, {
              state: 'connected',
              email: direct.emailAddress || prev.snapshot.email,
              tokenSource: 'browser_session',
              nonBlockingNotice: null,
              lastVerifiedAtMs: nowFn(),
            }),
          }));
          return true;
        }

        const err = direct.error;
        if (err.httpStatus === 401 || err.diagnosis === 'token_expired') {
          if (!opts?.hasRetriedAuth) {
            const refreshed = await tryOneSilentRefresh();
            if (refreshed?.connected) {
              return await loadInbox({ ...opts, tokenOverride: null, hasRetriedAuth: true });
            }
          }
          markTokenExpiredCleanly({
            tokenSource: 'browser_session',
            httpStatus: 401,
            googleReason: err.googleReason || 'token_expired',
            errorMessage: err.userMessage,
            consoleAction: err.consoleAction,
            setInboxError: true,
          });
          return false;
        }

        const inboxErr: GmailInboxErrorInfo = {
          httpStatus: err.httpStatus || 503,
          reason: err.googleReason || err.diagnosis,
          message: err.userMessage,
          isAuthError: err.httpStatus === 403,
        };

        if (
          err.httpStatus === 403 ||
          err.diagnosis === 'scope_missing' ||
          err.diagnosis === 'api_not_enabled' ||
          err.diagnosis === 'not_test_user'
        ) {
          clearScheduledRetry();
          setState((prev) => ({
            ...prev,
            inboxState: 'error',
            inboxError: inboxErr,
            snapshot: transitionGmailSnapshot(prev.snapshot, {
              state: 'error',
              httpStatus: err.httpStatus,
              googleReason: err.googleReason,
              errorMessage: err.userMessage,
              consoleAction: err.consoleAction,
            }),
          }));
          return false;
        }

        // Transient 429 / 5xx / network error: keep session active, show explicit inbox error (NEVER empty!)
        setState({ inboxState: 'error', inboxError: inboxErr });
        handleTransientFailure(
          err.httpStatus === 429 ? 'Gmail API rate limit reached' : 'Could not load Gmail inbox',
          {
            httpStatus: err.httpStatus || 503,
            googleReason: err.googleReason || 'NETWORK_ERROR',
            errorMessage: err.userMessage,
          },
          { scheduleAutoRetry: false }
        );
        return false;
      }

      // SERVER PKCE PATH (when connected via optional Background Server OAuth)
      const params = new URLSearchParams({
        filter: opts?.filter || 'all',
        maxResults: String(opts?.maxResults || 18),
      });
      if (opts?.q && opts.q.trim()) params.set('q', opts.q.trim());
      if (opts?.pageToken) params.set('pageToken', opts.pageToken);

      const res = await fetchWithTimeout(
        `/api/v1/gmail?${params.toString()}`,
        { headers: buildHeaders(null) },
        GMAIL_REQUEST_TIMEOUT_MS,
        fetchImpl
      );
      const json = await safeReadJson(res);

      if (res.status === 401 || json?.needsGmailAuth) {
        if (json?.diagnosis === 'disconnected' && !state.accessToken) {
          clearScheduledRetry();
          setState((prev) => ({
            ...prev,
            inboxState: 'idle',
            inboxError: null,
            snapshot: transitionGmailSnapshot(prev.snapshot, {
              state: 'disconnected',
              errorMessage: null,
            }),
          }));
          return false;
        }
        if (!opts?.hasRetriedAuth) {
          const refreshed = await tryOneSilentRefresh();
          if (refreshed?.connected) {
            return await loadInbox({ ...opts, tokenOverride: null, hasRetriedAuth: true });
          }
        }
        markTokenExpiredCleanly({
          tokenSource: 'server_pkce',
          httpStatus: 401,
          googleReason: json?.googleReason || json?.diagnosis || 'token_expired',
          errorMessage: json?.message || 'Session expired — click Reconnect Gmail to continue.',
          setInboxError: true,
        });
        return false;
      }

      if (res.status >= 500 || res.status === 429) {
        const inboxErr: GmailInboxErrorInfo = {
          httpStatus: res.status,
          reason: json?.googleReason || json?.diagnosis || `HTTP_${res.status}`,
          message:
            json?.message ||
            (res.status === 429
              ? 'Gmail API rate limit reached. Please wait a moment and tap Retry.'
              : `Could not load Gmail inbox (HTTP ${res.status}). Tap Retry.`),
        };
        setState({ inboxState: 'error', inboxError: inboxErr });
        handleTransientFailure(
          res.status === 429 ? 'Gmail API rate limit reached' : 'Could not refresh Gmail inbox',
          {
            httpStatus: res.status,
            googleReason: inboxErr.reason,
            errorMessage: inboxErr.message,
          },
          { scheduleAutoRetry: false }
        );
        return false;
      }

      if (!res.ok || !json?.success) {
        const inboxErr: GmailInboxErrorInfo = {
          httpStatus: res.status,
          reason: json?.googleReason || json?.diagnosis || `HTTP_${res.status}`,
          message: json?.message || `Unable to load Gmail inbox (HTTP ${res.status}).`,
        };
        setState({ inboxState: 'error', inboxError: inboxErr });
        handleTransientFailure(inboxErr.message, {
          httpStatus: res.status,
          googleReason: inboxErr.reason,
          errorMessage: inboxErr.message,
        });
        return false;
      }

      clearScheduledRetry();
      const fetched: GmailInboxItem[] = Array.isArray(json.data?.messages)
        ? json.data.messages
        : [];
      const mergedMessages = opts?.append
        ? [
            ...state.messages,
            ...fetched.filter((m) => !state.messages.some((existing) => existing.id === m.id)),
          ]
        : fetched;

      // Seed seenMessageIds with initial loaded inbox so existing old mail doesn't trigger fake "new email" toasts
      const seededSeen = Array.from(
        new Set([...state.seenMessageIds, ...fetched.map((m) => m.id)])
      ).slice(-500);

      setState((prev) => ({
        ...prev,
        messages: mergedMessages,
        inboxState: mergedMessages.length > 0 ? 'loaded' : 'empty',
        inboxError: null,
        nextPageToken: json.data?.nextPageToken || null,
        unreadTotal: json.data?.unreadTotal ?? prev.unreadTotal,
        syncedCount: json.data?.syncedCount ?? prev.syncedCount,
        lastHistoryId: json.data?.historyId || prev.lastHistoryId,
        seenMessageIds: seededSeen,
        consecutiveErrors: 0,
        backoffUntilMs: 0,
        snapshot: transitionGmailSnapshot(prev.snapshot, {
          state: 'connected',
          email: json.data?.emailAddress || prev.snapshot.email,
          tokenSource: json.data?.tokenSource || prev.snapshot.tokenSource,
          nonBlockingNotice: null,
          lastVerifiedAtMs: nowFn(),
        }),
      }));
      return true;
    } catch (err: any) {
      const inboxErr: GmailInboxErrorInfo = {
        httpStatus: err?.httpStatus || 0,
        reason: err?.isTimeout ? 'TIMEOUT' : 'NETWORK_ERROR',
        message: err?.isTimeout
          ? 'Inbox request timed out. Tap Retry.'
          : 'Network error while loading Gmail inbox. Tap Retry.',
      };
      setState({ inboxState: 'error', inboxError: inboxErr });
      handleTransientFailure(
        err?.isTimeout ? 'Inbox refresh timed out' : 'Network hiccup while loading Gmail',
        {
          httpStatus: err?.httpStatus || 503,
          googleReason: inboxErr.reason,
          errorMessage: inboxErr.message,
        },
        { scheduleAutoRetry: false }
      );
      return false;
    } finally {
      setState({ loadingList: false, loadingMore: false });
    }
  };

  const pollNewEmails = async (opts?: {
    manual?: boolean;
    tokenOverride?: string | null;
    hasRetriedAuth?: boolean;
  }): Promise<{ ok: boolean; newCount: number }> => {
    if (!fetchImpl) return { ok: false, newCount: 0 };
    if (!opts?.manual && state.backoffUntilMs > nowFn()) {
      return { ok: false, newCount: 0 };
    }
    const effectiveToken =
      opts?.tokenOverride !== undefined ? opts.tokenOverride : state.accessToken;

    if (!effectiveToken && state.snapshot.tokenSource !== 'server_pkce') {
      return { ok: false, newCount: 0 };
    }

    // Proactive silent refresh if browser token is near expiry (< 5 min)
    if (
      effectiveToken &&
      !opts?.hasRetriedAuth &&
      isTokenNearExpiry(state.expiresAtMs, nowFn())
    ) {
      const refreshed = await tryOneSilentRefresh();
      if (refreshed?.connected) {
        return await pollNewEmails({ ...opts, tokenOverride: null, hasRetriedAuth: true });
      }
      if (state.expiresAtMs && nowFn() >= state.expiresAtMs) {
        markTokenExpiredCleanly({
          tokenSource: 'browser_session',
          httpStatus: 401,
          googleReason: 'token_expired',
          errorMessage: 'Session expired — click Reconnect Gmail to continue.',
        });
        return { ok: false, newCount: 0 };
      }
    }

    if (opts?.manual) {
      setState({ syncing: true });
    }

    try {
      // PRIMARY PATH FOR BROWSER SESSION: Poll directly against Gmail API with Authorization: Bearer <token>
      if (effectiveToken) {
        const directPoll = await pollGmailNewMessagesDirectlyInBrowser(
          effectiveToken,
          {
            sinceHistoryId: state.lastHistoryId,
            maxBatch: 10,
          },
          fetchImpl
        );

        if (directPoll.ok) {
          clearScheduledRetry();
          const incoming = directPoll.messages;
          const { fresh, nextSeenIds } = dedupeNewGmailMessages(incoming, state.seenMessageIds);
          const isInitialBaseline =
            state.lastPolledAtMs === null && state.seenMessageIds.length === 0;

          const mergedList =
            incoming.length > 0 && state.messages.length === 0
              ? incoming
              : fresh.length > 0
              ? [...fresh, ...state.messages.filter((m) => !fresh.some((f) => f.id === m.id))]
              : state.messages;

          setState((prev) => ({
            ...prev,
            messages: mergedList,
            inboxState:
              mergedList.length > 0
                ? 'loaded'
                : prev.inboxState === 'idle'
                ? 'empty'
                : prev.inboxState,
            inboxError: null,
            syncedCount: prev.syncedCount + (!isInitialBaseline ? fresh.length : 0),
            unreadTotal:
              mergedList.length > 0
                ? mergedList.filter((m) => m.isUnread).length
                : directPoll.unreadTotal,
            lastHistoryId: directPoll.historyId || prev.lastHistoryId,
            seenMessageIds: Array.from(
              new Set([...nextSeenIds, ...incoming.map((m) => m.id)])
            ).slice(-500),
            consecutiveErrors: 0,
            backoffUntilMs: 0,
            lastPolledAtMs: nowFn(),
            snapshot: transitionGmailSnapshot(prev.snapshot, {
              state: 'connected',
              email: directPoll.emailAddress || prev.snapshot.email,
              tokenSource: 'browser_session',
              nonBlockingNotice: null,
              lastVerifiedAtMs: nowFn(),
              statusMessage:
                opts?.manual || (!isInitialBaseline && fresh.length > 0)
                  ? fresh.length > 0 && !isInitialBaseline
                    ? `Synced ${fresh.length} new email alert${fresh.length === 1 ? '' : 's'} (metadata & snippets only).`
                    : `Inbox is up to date (${directPoll.emailAddress || prev.snapshot.email || 'read-only'}).`
                  : prev.snapshot.statusMessage,
            }),
          }));

          if (!isInitialBaseline && fresh.length > 0) {
            emitAlertsForNewEmails(fresh);
            feedSyncedCallback?.();
          }

          return { ok: true, newCount: isInitialBaseline ? 0 : fresh.length };
        }

        const err = directPoll.error;
        if (err.httpStatus === 401 || err.diagnosis === 'token_expired') {
          if (!opts?.hasRetriedAuth) {
            const refreshed = await tryOneSilentRefresh();
            if (refreshed?.connected) {
              return await pollNewEmails({ ...opts, tokenOverride: null, hasRetriedAuth: true });
            }
          }
          markTokenExpiredCleanly({
            tokenSource: 'browser_session',
            httpStatus: 401,
            googleReason: err.googleReason || 'token_expired',
            errorMessage: err.userMessage,
            consoleAction: err.consoleAction,
          });
          return { ok: false, newCount: 0 };
        }

        handleTransientFailure(
          err.httpStatus === 429
            ? 'Gmail rate limit reached'
            : 'Could not check for new emails right now',
          {
            httpStatus: err.httpStatus || 503,
            googleReason: err.googleReason || 'NETWORK_ERROR',
            errorMessage: err.userMessage,
          },
          { scheduleAutoRetry: false }
        );
        return { ok: false, newCount: 0 };
      }

      // SERVER PKCE PATH
      const res = await fetchWithTimeout(
        '/api/v1/gmail',
        {
          method: 'POST',
          headers: buildHeaders(null),
          body: JSON.stringify({
            action: 'poll',
            sinceHistoryId: state.lastHistoryId || undefined,
            onlyUnread: true,
            maxBatch: 8,
          }),
        },
        GMAIL_REQUEST_TIMEOUT_MS,
        fetchImpl
      );
      const json = await safeReadJson(res);

      if (res.status === 401 || json?.needsGmailAuth) {
        if (json?.diagnosis === 'disconnected' && !state.accessToken) {
          clearScheduledRetry();
          setState((prev) => ({
            ...prev,
            snapshot: transitionGmailSnapshot(prev.snapshot, {
              state: 'disconnected',
              errorMessage: null,
            }),
          }));
          return { ok: false, newCount: 0 };
        }
        if (!opts?.hasRetriedAuth) {
          const refreshed = await tryOneSilentRefresh();
          if (refreshed?.connected) {
            return await pollNewEmails({ ...opts, tokenOverride: null, hasRetriedAuth: true });
          }
        }
        markTokenExpiredCleanly({
          tokenSource: 'server_pkce',
          httpStatus: 401,
          googleReason: json?.googleReason || json?.diagnosis || 'token_expired',
          errorMessage: json?.message || 'Session expired — click Reconnect Gmail to continue.',
        });
        return { ok: false, newCount: 0 };
      }

      if (res.status === 429 || res.status >= 500) {
        handleTransientFailure(
          res.status === 429
            ? 'Gmail rate limit reached'
            : 'Could not check for new emails right now',
          {
            httpStatus: res.status,
            googleReason: json?.googleReason || `HTTP_${res.status}`,
            errorMessage: json?.message || `Temporary error (HTTP ${res.status}).`,
          },
          { scheduleAutoRetry: false }
        );
        return { ok: false, newCount: 0 };
      }

      if (!res.ok || !json?.success) {
        if (opts?.manual) {
          handleTransientFailure(json?.message || 'Gmail sync failed', {
            httpStatus: res.status,
            googleReason: json?.googleReason || json?.diagnosis || `HTTP_${res.status}`,
            errorMessage: json?.message || 'Gmail sync failed.',
          });
        }
        return { ok: false, newCount: 0 };
      }

      clearScheduledRetry();
      const incomingNew: GmailInboxItem[] = Array.isArray(json.data?.newMessages)
        ? json.data.newMessages
        : [];
      const latestInbox: GmailInboxItem[] = Array.isArray(json.data?.messages)
        ? json.data.messages
        : [];

      const { fresh, nextSeenIds } = dedupeNewGmailMessages(incomingNew, state.seenMessageIds);
      const isInitialBaseline = state.lastPolledAtMs === null && state.seenMessageIds.length === 0;

      // Merge any fresh messages to top of cached list without clobbering user's loaded pages
      const mergedList =
        latestInbox.length > 0 && state.messages.length === 0
          ? latestInbox
          : fresh.length > 0
          ? [...fresh, ...state.messages.filter((m) => !fresh.some((f) => f.id === m.id))]
          : state.messages;

      setState((prev) => ({
        ...prev,
        messages: mergedList,
        inboxState:
          mergedList.length > 0
            ? 'loaded'
            : prev.inboxState === 'idle'
            ? 'empty'
            : prev.inboxState,
        inboxError: null,
        syncedCount: json.data?.totalSynced ?? prev.syncedCount,
        unreadTotal: json.data?.unreadTotal ?? prev.unreadTotal,
        lastHistoryId: json.data?.historyId || prev.lastHistoryId,
        seenMessageIds: Array.from(
          new Set([...nextSeenIds, ...latestInbox.map((m) => m.id)])
        ).slice(-500),
        consecutiveErrors: 0,
        backoffUntilMs: 0,
        lastPolledAtMs: nowFn(),
        snapshot: transitionGmailSnapshot(prev.snapshot, {
          state: 'connected',
          email: json.data?.emailAddress || prev.snapshot.email,
          tokenSource: json.data?.tokenSource || prev.snapshot.tokenSource,
          nonBlockingNotice: null,
          lastVerifiedAtMs: nowFn(),
          statusMessage:
            opts?.manual || (json.data?.syncedNow || 0) > 0
              ? json.message || `Synced Gmail (${json.data?.emailAddress || prev.snapshot.email || 'read-only'}).`
              : prev.snapshot.statusMessage,
        }),
      }));

      // Emit in-app toasts / desktop notifications for genuinely new emails
      if (!isInitialBaseline && fresh.length > 0) {
        emitAlertsForNewEmails(fresh);
      }

      if ((json.data?.syncedNow || 0) > 0 || fresh.length > 0) {
        feedSyncedCallback?.();
      }

      return { ok: true, newCount: fresh.length };
    } catch (err: any) {
      handleTransientFailure(
        'Could not check Gmail right now',
        {
          httpStatus: err?.httpStatus || 503,
          googleReason: err?.isTimeout ? 'TIMEOUT' : 'NETWORK_ERROR',
          errorMessage: err?.message || 'Could not reach Gmail.',
        },
        { scheduleAutoRetry: false }
      );
      return { ok: false, newCount: 0 };
    } finally {
      if (opts?.manual) {
        setState({ syncing: false });
      }
    }
  };

  const disconnect = async (): Promise<{ message: string; error?: string }> => {
    clearScheduledRetry();
    let message = 'Gmail disconnected and OAuth tokens revoked.';
    let errMsg: string | undefined;

    if (fetchImpl) {
      try {
        const res = await fetchWithTimeout(
          '/api/v1/connect/gmail/disconnect',
          {
            method: 'POST',
            headers: buildHeaders(),
          },
          GMAIL_REQUEST_TIMEOUT_MS,
          fetchImpl
        );
        const json = await safeReadJson(res);
        if (json?.message) message = json.message;
      } catch (err: any) {
        errMsg = err?.message || 'Disconnected locally, but could not confirm server revocation.';
      }
    }

    clearTokenInternal('explicit_disconnect');
    setState((prev) => ({
      ...prev,
      messages: [],
      inboxState: 'idle',
      inboxError: null,
      nextPageToken: null,
      unreadTotal: 0,
      lastHistoryId: null,
      seenMessageIds: [],
      toastAlerts: [],
      consecutiveErrors: 0,
      backoffUntilMs: 0,
      lastPolledAtMs: null,
      snapshot: transitionGmailSnapshot(prev.snapshot, {
        state: 'disconnected',
        statusMessage: errMsg ? null : message,
        errorMessage: errMsg || null,
      }),
    }));

    return { message, error: errMsg };
  };

  const clearOnSignOut = () => {
    clearScheduledRetry();
    clearTokenInternal('explicit_sign_out');
    setState((prev) => ({
      ...prev,
      messages: [],
      inboxState: 'idle',
      inboxError: null,
      nextPageToken: null,
      unreadTotal: 0,
      syncedCount: 0,
      lastHistoryId: null,
      seenMessageIds: [],
      toastAlerts: [],
      consecutiveErrors: 0,
      backoffUntilMs: 0,
      lastPolledAtMs: null,
      snapshot: transitionGmailSnapshot(prev.snapshot, {
        state: 'disconnected',
        statusMessage: null,
        errorMessage: null,
      }),
    }));
  };

  const dismissToast = (toastId: string) => {
    setState((prev) => ({
      ...prev,
      toastAlerts: prev.toastAlerts.filter((t) => t.id !== toastId),
    }));
  };

  const updateAlertPrefs = (patch: Partial<GmailAlertPreferences>) => {
    const nextPrefs = { ...state.alertPrefs, ...patch };
    if (persistStorage) {
      writeAlertPrefs(nextPrefs);
    }
    setState({ alertPrefs: nextPrefs });
  };

  return {
    getState,
    subscribe,
    buildHeaders,
    setBrowserToken,
    setSnapshotTransition,
    checkStatus,
    loadInbox,
    pollNewEmails,
    disconnect,
    clearOnSignOut,
    dismissToast,
    updateAlertPrefs,
    setNotificationOpenHandler,
    setFeedSyncedHandler,
    // Exposed for deterministic testing of transient errors / alerts
    handleTransientFailure,
    emitAlertsForNewEmails,
  };
}

// App-level singleton store mounted above all React components & pages
export const gmailStore = createGmailStoreInstance();

export function useGmailStore(): GmailStoreState {
  return useSyncExternalStore(gmailStore.subscribe, gmailStore.getState, gmailStore.getState);
}

export function clearGmailStoreOnSignOut(): void {
  gmailStore.clearOnSignOut();
}
