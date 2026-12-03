import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { encryptSecret, decryptSecret } from './connectionsStore.js';
import { sanitizeDiagnosticText } from '../diagnostics/safeDebugStore.js';

export const GMAIL_READONLY_SCOPE = 'https://www.googleapis.com/auth/gmail.readonly';
export const GOOGLE_OAUTH_AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
export const GOOGLE_OAUTH_TOKEN_URL = 'https://oauth2.googleapis.com/token';
export const GOOGLE_OAUTH_REVOKE_URL = 'https://oauth2.googleapis.com/revoke';

export type GmailDiagnosisCode =
  | 'connected'
  | 'disconnected'
  | 'not_configured'
  | 'token_expired'
  | 'not_test_user'
  | 'api_not_enabled'
  | 'scope_missing'
  | 'rate_limited'
  | 'project_mismatch'
  | 'unknown_error';

export interface GmailErrorDiagnosis {
  diagnosis: GmailDiagnosisCode;
  httpStatus: number;
  googleReason: string;
  googleStatus: string;
  userMessage: string;
  consoleAction: string;
}

export interface StoredGmailOAuthToken {
  userId: string;
  email: string | null;
  scope: string;
  encryptedRefreshToken: string;
  encryptedAccessToken?: string;
  accessTokenExpiresAtMs?: number;
  connectedAt: string;
  updatedAt: string;
}

interface PendingPkceState {
  userId: string;
  codeVerifier: string;
  redirectUri: string;
  returnTab: string;
  createdAtMs: number;
}

const GMAIL_TOKENS_FILE = path.resolve(process.cwd(), '.aegis-gmail-oauth.json');
const PKCE_STATE_TTL_MS = 10 * 60 * 1000; // 10 minutes

declare global {
  var __aegisGmailPkceStates: Map<string, PendingPkceState> | undefined;
  var __aegisGmailOAuthTokens: Map<string, StoredGmailOAuthToken> | undefined;
  var __aegisGmailOAuthHydrated: boolean | undefined;
}

function getPkceMap(): Map<string, PendingPkceState> {
  if (!global.__aegisGmailPkceStates) {
    global.__aegisGmailPkceStates = new Map();
  }
  // Sweep expired states
  const now = Date.now();
  for (const [k, v] of global.__aegisGmailPkceStates.entries()) {
    if (now - v.createdAtMs > PKCE_STATE_TTL_MS) {
      global.__aegisGmailPkceStates.delete(k);
    }
  }
  return global.__aegisGmailPkceStates;
}

function getTokenStore(): Map<string, StoredGmailOAuthToken> {
  if (!global.__aegisGmailOAuthTokens) {
    global.__aegisGmailOAuthTokens = new Map();
  }
  if (!global.__aegisGmailOAuthHydrated) {
    global.__aegisGmailOAuthHydrated = true;
    try {
      if (fs.existsSync(GMAIL_TOKENS_FILE)) {
        const raw = JSON.parse(fs.readFileSync(GMAIL_TOKENS_FILE, 'utf8'));
        if (Array.isArray(raw)) {
          for (const rec of raw) {
            if (rec?.userId && rec?.encryptedRefreshToken) {
              global.__aegisGmailOAuthTokens.set(String(rec.userId), rec as StoredGmailOAuthToken);
            }
          }
        }
      }
    } catch {
      // Ignore corrupt local token cache
    }
  }
  return global.__aegisGmailOAuthTokens;
}

function persistTokenStore(): void {
  try {
    const list = Array.from(getTokenStore().values());
    fs.writeFileSync(GMAIL_TOKENS_FILE, JSON.stringify(list, null, 2), { mode: 0o600 });
  } catch {
    // Non-fatal in read-only filesystems
  }
}

export function getGoogleOAuthServerConfig(): {
  configured: boolean;
  clientId: string;
  clientSecret: string;
  missingVars: string[];
} {
  const clientId = (process.env.GOOGLE_OAUTH_CLIENT_ID || '').trim();
  const clientSecret = (process.env.GOOGLE_OAUTH_CLIENT_SECRET || '').trim();
  const missingVars: string[] = [];
  if (!clientId) missingVars.push('GOOGLE_OAUTH_CLIENT_ID');
  if (!clientSecret) missingVars.push('GOOGLE_OAUTH_CLIENT_SECRET');
  return {
    configured: Boolean(clientId && clientSecret),
    clientId,
    clientSecret,
    missingVars,
  };
}

/**
 * Computes the exact Authorized Redirect URI for the current runtime request or APP_URL.
 */
export function resolveGmailCallbackRedirectUri(request?: Request): string {
  const envAppUrl = (process.env.APP_URL || '').trim().replace(/\/+$/, '');
  if (envAppUrl && /^https?:\/\//i.test(envAppUrl)) {
    return `${envAppUrl}/api/v1/connect/gmail/callback`;
  }
  if (request) {
    const url = new URL(request.url);
    const proto = request.headers.get('x-forwarded-proto') || url.protocol.replace(':', '');
    const host = request.headers.get('x-forwarded-host') || request.headers.get('host') || url.host;
    return `${proto}://${host}/api/v1/connect/gmail/callback`;
  }
  return 'http://localhost:3000/api/v1/connect/gmail/callback';
}

function base64UrlEncode(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Creates a cryptographically random state + PKCE verifier/challenge pair and builds
 * the Google OAuth 2.0 Authorization URL requesting ONLY gmail.readonly.
 */
export function createGmailPkceAuthorizationStart(params: {
  userId: string;
  redirectUri: string;
  returnTab?: string;
}): {
  authUrl: string;
  state: string;
  redirectUri: string;
} {
  const cfg = getGoogleOAuthServerConfig();
  if (!cfg.configured) {
    throw new Error(
      `Server Google OAuth is not configured yet. Missing secret(s): ${cfg.missingVars.join(', ')}.`
    );
  }

  const state = base64UrlEncode(crypto.randomBytes(24));
  const codeVerifier = base64UrlEncode(crypto.randomBytes(48));
  const codeChallenge = base64UrlEncode(
    crypto.createHash('sha256').update(codeVerifier, 'ascii').digest()
  );

  const safeReturnTab = ['feed', 'catalog', 'whatsapp', 'gmail', 'settings'].includes(
    String(params.returnTab || '')
  )
    ? String(params.returnTab)
    : 'gmail';

  getPkceMap().set(state, {
    userId: params.userId,
    codeVerifier,
    redirectUri: params.redirectUri,
    returnTab: safeReturnTab,
    createdAtMs: Date.now(),
  });

  const authParams = new URLSearchParams({
    client_id: cfg.clientId,
    redirect_uri: params.redirectUri,
    response_type: 'code',
    scope: GMAIL_READONLY_SCOPE,
    access_type: 'offline',
    include_granted_scopes: 'true',
    prompt: 'consent',
    state,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256',
  });

  return {
    authUrl: `${GOOGLE_OAUTH_AUTH_URL}?${authParams.toString()}`,
    state,
    redirectUri: params.redirectUri,
  };
}

/**
 * Validates and consumes a one-time PKCE state parameter.
 */
export function consumeGmailPkceState(state: string): PendingPkceState | null {
  const clean = String(state || '').trim();
  if (!clean) return null;
  const map = getPkceMap();
  const entry = map.get(clean);
  if (!entry) return null;
  map.delete(clean);
  if (Date.now() - entry.createdAtMs > PKCE_STATE_TTL_MS) {
    return null;
  }
  return entry;
}

/**
 * Exchanges the authorization code + PKCE verifier for tokens on the server and stores
 * the refresh token encrypted with AES-256-GCM via CONNECTION_ENCRYPTION_KEY.
 */
export async function exchangeGmailCodeAndStoreEncrypted(params: {
  userId: string;
  code: string;
  codeVerifier: string;
  redirectUri: string;
}): Promise<{ email: string | null; scope: string }> {
  const cfg = getGoogleOAuthServerConfig();
  if (!cfg.configured) {
    throw new Error(`Missing OAuth secrets: ${cfg.missingVars.join(', ')}`);
  }

  const tokenBody = new URLSearchParams({
    code: params.code,
    client_id: cfg.clientId,
    client_secret: cfg.clientSecret,
    redirect_uri: params.redirectUri,
    grant_type: 'authorization_code',
    code_verifier: params.codeVerifier,
  });

  const tokenRes = await fetch(GOOGLE_OAUTH_TOKEN_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: tokenBody.toString(),
  });

  const tokenJson = (await tokenRes.json().catch(() => null)) as any;
  if (!tokenRes.ok || !tokenJson?.access_token) {
    const errCode = String(tokenJson?.error || `HTTP_${tokenRes.status}`);
    const errDesc = sanitizeDiagnosticText(
      tokenJson?.error_description || 'OAuth token exchange failed.'
    );
    throw Object.assign(new Error(`${errCode}: ${errDesc}`), {
      httpStatus: tokenRes.status,
      googleReason: errCode,
    });
  }

  const accessToken = String(tokenJson.access_token);
  const grantedScope = String(tokenJson.scope || '');
  const expiresInSec = Number(tokenJson.expires_in || 3500);
  const existing = getTokenStore().get(params.userId);
  const refreshToken = tokenJson.refresh_token ? String(tokenJson.refresh_token) : null;

  // Fetch email address via Gmail profile (best-effort; never log token)
  let email: string | null = existing?.email || null;
  try {
    const profRes = await fetch('https://gmail.googleapis.com/gmail/v1/users/me/profile', {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    if (profRes.ok) {
      const profData = (await profRes.json().catch(() => null)) as any;
      if (profData?.emailAddress) {
        email = String(profData.emailAddress);
      }
    }
  } catch {
    // Non-fatal
  }

  const encryptedRefreshToken = refreshToken
    ? encryptSecret(refreshToken)
    : existing?.encryptedRefreshToken || encryptSecret(accessToken);

  const nowIso = new Date().toISOString();
  const record: StoredGmailOAuthToken = {
    userId: params.userId,
    email,
    scope: grantedScope || GMAIL_READONLY_SCOPE,
    encryptedRefreshToken,
    encryptedAccessToken: encryptSecret(accessToken),
    accessTokenExpiresAtMs: Date.now() + Math.max(60, expiresInSec - 60) * 1000,
    connectedAt: existing?.connectedAt || nowIso,
    updatedAt: nowIso,
  };

  getTokenStore().set(params.userId, record);
  persistTokenStore();

  return { email, scope: record.scope };
}

export function getStoredGmailTokenMeta(userId: string): {
  connected: boolean;
  email: string | null;
  scope: string | null;
  connectedAt: string | null;
} {
  const rec = getTokenStore().get(userId);
  if (!rec) {
    return { connected: false, email: null, scope: null, connectedAt: null };
  }
  return {
    connected: true,
    email: rec.email,
    scope: rec.scope,
    connectedAt: rec.connectedAt,
  };
}

/**
 * Lists all users who opted into optional Background Server OAuth (PKCE refresh token).
 * Used exclusively by the server-side scheduled alert poller (metadata-only).
 */
export function listStoredServerGmailUsers(): Array<{ userId: string; email: string | null }> {
  return Array.from(getTokenStore().values()).map((rec) => ({
    userId: rec.userId,
    email: rec.email,
  }));
}

/**
 * Returns a fresh server-side Gmail access token for the user by decrypting the
 * AES-256-GCM stored access/refresh token and refreshing via Google if expired.
 */
export async function resolveServerGmailAccessToken(
  userId: string,
  opts?: { forceRefresh?: boolean }
): Promise<{
  accessToken: string;
  email: string | null;
} | null> {
  const rec = getTokenStore().get(userId);
  if (!rec) return null;

  if (
    !opts?.forceRefresh &&
    rec.encryptedAccessToken &&
    rec.accessTokenExpiresAtMs &&
    Date.now() < rec.accessTokenExpiresAtMs
  ) {
    try {
      return {
        accessToken: decryptSecret(rec.encryptedAccessToken),
        email: rec.email,
      };
    } catch {
      // Fall through to refresh
    }
  }

  const cfg = getGoogleOAuthServerConfig();
  if (!cfg.configured) return null;

  let refreshToken: string;
  try {
    refreshToken = decryptSecret(rec.encryptedRefreshToken);
  } catch {
    throw Object.assign(
      new Error('Stored Gmail token could not be decrypted. Please reconnect Gmail.'),
      { httpStatus: 401, googleReason: 'token_decrypt_failed' }
    );
  }

  const body = new URLSearchParams({
    client_id: cfg.clientId,
    client_secret: cfg.clientSecret,
    refresh_token: refreshToken,
    grant_type: 'refresh_token',
  });

  const res = await fetch(GOOGLE_OAUTH_TOKEN_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
  });
  const json = (await res.json().catch(() => null)) as any;

  if (!res.ok || !json?.access_token) {
    const errCode = String(json?.error || `HTTP_${res.status}`);
    throw Object.assign(
      new Error(
        errCode === 'invalid_grant'
          ? 'Your Gmail connection expired (in Testing mode Google refresh tokens expire after 7 days). Please reconnect Gmail.'
          : sanitizeDiagnosticText(json?.error_description || 'Could not refresh Gmail token.')
      ),
      { httpStatus: 401, googleReason: errCode }
    );
  }

  const freshAccess = String(json.access_token);
  const expiresInSec = Number(json.expires_in || 3500);
  rec.encryptedAccessToken = encryptSecret(freshAccess);
  rec.accessTokenExpiresAtMs = Date.now() + Math.max(60, expiresInSec - 60) * 1000;
  rec.updatedAt = new Date().toISOString();
  getTokenStore().set(userId, rec);
  persistTokenStore();

  return { accessToken: freshAccess, email: rec.email };
}

/**
 * Revokes the user's Google OAuth token at Google and deletes it from our store.
 */
export async function revokeAndDeleteStoredGmailToken(userId: string): Promise<{
  revokedAtGoogle: boolean;
  deletedLocally: boolean;
}> {
  const store = getTokenStore();
  const rec = store.get(userId);
  let revokedAtGoogle = false;

  if (rec) {
    const tokensToRevoke: string[] = [];
    try {
      tokensToRevoke.push(decryptSecret(rec.encryptedRefreshToken));
    } catch {
      // ignore
    }
    if (rec.encryptedAccessToken) {
      try {
        tokensToRevoke.push(decryptSecret(rec.encryptedAccessToken));
      } catch {
        // ignore
      }
    }

    for (const tok of tokensToRevoke) {
      try {
        const res = await fetch(GOOGLE_OAUTH_REVOKE_URL, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ token: tok }).toString(),
        });
        if (res.ok) {
          revokedAtGoogle = true;
          break;
        }
      } catch {
        // Non-fatal
      }
    }

    store.delete(userId);
    persistTokenStore();
    return { revokedAtGoogle, deletedLocally: true };
  }

  return { revokedAtGoogle: false, deletedLocally: false };
}

/**
 * Reads a Google Gmail API error response body and classifies the exact 401/403/429 failure reason.
 */
export function classifyGmailApiError(httpStatus: number, errorBody: any): GmailErrorDiagnosis {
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
      diagnosis: 'token_expired',
      httpStatus,
      googleReason: reason,
      googleStatus: googleStatus || 'UNAUTHENTICATED',
      userMessage:
        'Your Gmail access token expired or was revoked. Click Connect Gmail to sign in again.',
      consoleAction:
        'Note: In Google Cloud OAuth Testing mode, refresh tokens expire automatically after 7 days.',
    };
  }

  if (
    reason === 'accessNotConfigured' ||
    reason === 'SERVICE_DISABLED' ||
    lowerMsg.includes('gmail api has not been used') ||
    lowerMsg.includes('it is disabled')
  ) {
    return {
      diagnosis: 'api_not_enabled',
      httpStatus,
      googleReason: reason || 'accessNotConfigured',
      googleStatus: googleStatus || 'PERMISSION_DENIED',
      userMessage: 'Gmail API is not enabled in your Google Cloud project yet (403 accessNotConfigured).',
      consoleAction:
        'Open Google Cloud Console -> APIs & Services -> Library -> search "Gmail API" -> click Enable on the same project as your OAuth client.',
    };
  }

  if (
    reason === 'access_denied' ||
    lowerMsg.includes('not completed the google verification') ||
    lowerMsg.includes('test user') ||
    lowerMsg.includes('access blocked')
  ) {
    return {
      diagnosis: 'not_test_user',
      httpStatus,
      googleReason: reason || 'access_denied',
      googleStatus: googleStatus || 'PERMISSION_DENIED',
      userMessage:
        'Google blocked access because your Gmail address is not listed as a Test User on the OAuth Consent Screen (403 access_denied).',
      consoleAction:
        'Open Google Cloud Console -> Google Auth Platform -> Audience -> Test users -> Add your Gmail and teacher Gmail.',
    };
  }

  if (
    reason === 'insufficientPermissions' ||
    reason === 'ACCESS_TOKEN_SCOPE_INSUFFICIENT' ||
    lowerMsg.includes('insufficient authentication scopes') ||
    lowerMsg.includes('insufficient permission')
  ) {
    return {
      diagnosis: 'scope_missing',
      httpStatus,
      googleReason: reason || 'insufficientPermissions',
      googleStatus: googleStatus || 'PERMISSION_DENIED',
      userMessage:
        'The granted Google token is missing the gmail.readonly permission (403 insufficientPermissions).',
      consoleAction:
        'Reconnect Gmail and check the permission box for "View your email messages and settings", and ensure https://www.googleapis.com/auth/gmail.readonly is added in Google Auth Platform -> Data Access.',
    };
  }

  if (
    httpStatus === 429 ||
    reason === 'rateLimitExceeded' ||
    reason === 'userRateLimitExceeded' ||
    reason === 'quotaExceeded'
  ) {
    return {
      diagnosis: 'rate_limited',
      httpStatus,
      googleReason: reason || 'rateLimitExceeded',
      googleStatus: googleStatus || 'RESOURCE_EXHAUSTED',
      userMessage: 'Gmail API rate limit reached. Sync will retry automatically with backoff.',
      consoleAction: 'Reduce sync frequency or wait 1–2 minutes before syncing again.',
    };
  }

  if (httpStatus === 403 && lowerMsg.includes('project')) {
    return {
      diagnosis: 'project_mismatch',
      httpStatus,
      googleReason: reason || 'project_mismatch',
      googleStatus: googleStatus || 'PERMISSION_DENIED',
      userMessage:
        'Google returned 403 due to a Google Cloud project mismatch between the OAuth client and Gmail API.',
      consoleAction:
        'Verify your OAuth client ID belongs to the exact same Google Cloud project where Gmail API is enabled.',
    };
  }

  return {
    diagnosis: 'unknown_error',
    httpStatus,
    googleReason: reason,
    googleStatus: googleStatus || `HTTP_${httpStatus}`,
    userMessage: sanitizeDiagnosticText(rawMessage || `Gmail API returned HTTP ${httpStatus}.`),
    consoleAction: 'Inspect the Diagnostics panel for the exact Google error code and reason.',
  };
}

/**
 * Calls the Gmail API with automatic exponential backoff + jitter on 429 and 5xx responses.
 */
export async function fetchGmailJsonWithBackoff(
  accessToken: string,
  pathSuffix: string,
  init?: RequestInit,
  maxAttempts = 3
): Promise<{ ok: boolean; status: number; data: any }> {
  const url = `https://gmail.googleapis.com/gmail/v1/users/me${pathSuffix}`;
  let lastResult: { ok: boolean; status: number; data: any } = { ok: false, status: 500, data: null };

  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12_000);
    try {
      const res = await fetch(url, {
        ...init,
        signal: controller.signal,
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': 'application/json',
          ...(init?.headers || {}),
        },
      });
      const data = await res.json().catch(() => null);
      lastResult = { ok: res.ok, status: res.status, data };

      const retryable = res.status === 429 || (res.status >= 500 && res.status <= 599);
      if (!retryable || attempt === maxAttempts - 1) {
        return lastResult;
      }
    } catch (err: any) {
      lastResult = {
        ok: false,
        status: err?.name === 'AbortError' ? 504 : 503,
        data: { error: { message: 'Gmail request timed out or network failed.', status: 'UNAVAILABLE' } },
      };
      if (attempt === maxAttempts - 1) {
        return lastResult;
      }
    } finally {
      clearTimeout(timer);
    }

    // Exponential backoff with jitter: ~350ms, ~900ms
    const baseMs = 300 * Math.pow(2, attempt);
    const jitterMs = Math.floor(Math.random() * 200);
    await new Promise((r) => setTimeout(r, baseMs + jitterMs));
  }

  return lastResult;
}

/**
 * Verifies a Google OAuth access token's granted scopes via POST form body
 * (never in URL query params; Google's tokeninfo endpoint requires access_token
 * in the form body rather than an Authorization header).
 */
export async function verifyGoogleAccessTokenScopes(accessToken: string): Promise<{
  checked: boolean;
  valid: boolean;
  hasGmailReadonly: boolean;
  scope: string;
  email: string | null;
  expiresInSec: number | null;
  aud: string | null;
  audienceProjectNumber: string | null;
}> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8_000);
  try {
    const res = await fetch('https://oauth2.googleapis.com/tokeninfo', {
      method: 'POST',
      signal: controller.signal,
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ access_token: accessToken }).toString(),
    });
    const data = (await res.json().catch(() => null)) as any;
    if (res.status === 400 || res.status === 401) {
      return {
        checked: true,
        valid: false,
        hasGmailReadonly: false,
        scope: '',
        email: null,
        expiresInSec: 0,
        aud: null,
        audienceProjectNumber: null,
      };
    }
    if (!res.ok || !data) {
      // Non-fatal network/5xx on tokeninfo; let the /profile probe decide
      return {
        checked: false,
        valid: true,
        hasGmailReadonly: true,
        scope: '',
        email: null,
        expiresInSec: null,
        aud: null,
        audienceProjectNumber: null,
      };
    }
    const scopeStr = String(data.scope || '');
    const scopes = scopeStr
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const aud = typeof data.aud === 'string' ? data.aud : null;
    const projMatch = aud ? aud.match(/^(\d+)-/) : null;
    const expiresNum = Number(data.expires_in);
    return {
      checked: true,
      valid: true,
      hasGmailReadonly: scopes.includes(GMAIL_READONLY_SCOPE),
      scope: scopeStr,
      email: typeof data.email === 'string' ? data.email : null,
      expiresInSec: Number.isFinite(expiresNum) && expiresNum >= 0 ? expiresNum : null,
      aud,
      audienceProjectNumber: projMatch ? projMatch[1] : null,
    };
  } catch {
    return {
      checked: false,
      valid: true,
      hasGmailReadonly: true,
      scope: '',
      email: null,
      expiresInSec: null,
      aud: null,
      audienceProjectNumber: null,
    };
  } finally {
    clearTimeout(timer);
  }
}
