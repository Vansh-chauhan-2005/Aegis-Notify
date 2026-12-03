import { authenticateUserRequest } from '../../../../../../lib/auth/requestAuth.js';
import {
  classifyGmailApiError,
  fetchGmailJsonWithBackoff,
  getGoogleOAuthServerConfig,
  getStoredGmailTokenMeta,
  GMAIL_READONLY_SCOPE,
  resolveGmailCallbackRedirectUri,
  resolveServerGmailAccessToken,
  verifyGoogleAccessTokenScopes,
} from '../../../../../../lib/integrations/gmailOAuthService.js';

export async function GET(request: Request) {
  const auth = authenticateUserRequest(request);
  if (!auth.ok || !auth.user) {
    return auth.response!;
  }

  const url = new URL(request.url);
  const forceRefresh = url.searchParams.get('refresh') === '1';

  const cfg = getGoogleOAuthServerConfig();
  const redirectUri = resolveGmailCallbackRedirectUri(request);
  const storedMeta = getStoredGmailTokenMeta(auth.user.userId);
  const headerToken = (request.headers.get('x-google-access-token') || '').trim();

  let accessToken: string | null = null;
  let tokenSource: 'server_pkce' | 'browser_session' | 'none' = 'none';
  let resolvedEmail = storedMeta.email;
  let serverRefreshErr: any = null;

  if (headerToken.length >= 16 && !/[\r\n]/.test(headerToken)) {
    accessToken = headerToken;
    tokenSource = 'browser_session';
  }

  if (!accessToken && storedMeta.connected) {
    try {
      const serverTok = await resolveServerGmailAccessToken(auth.user.userId, { forceRefresh });
      if (serverTok) {
        accessToken = serverTok.accessToken;
        resolvedEmail = serverTok.email || resolvedEmail;
        tokenSource = 'server_pkce';
      }
    } catch (err: any) {
      serverRefreshErr = err;
    }
  } else if (forceRefresh && storedMeta.connected) {
    try {
      const serverTok = await resolveServerGmailAccessToken(auth.user.userId, { forceRefresh: true });
      if (serverTok) {
        accessToken = serverTok.accessToken;
        resolvedEmail = serverTok.email || resolvedEmail;
        tokenSource = 'server_pkce';
      }
    } catch (err: any) {
      serverRefreshErr = err;
    }
  }

  if (!accessToken && serverRefreshErr) {
    return Response.json({
      success: true,
      data: {
        status: 'token_expired',
        errorCode: 'TOKEN_EXPIRED',
        statusLabel: 'Token Expired',
        connected: false,
        tokenSource: 'server_pkce',
        oauthServerConfigured: cfg.configured,
        missingSecrets: cfg.missingVars,
        redirectUri,
        scope: GMAIL_READONLY_SCOPE,
        email: storedMeta.email,
        httpStatus: serverRefreshErr?.httpStatus || 401,
        googleReason: serverRefreshErr?.googleReason || 'invalid_grant',
        message:
          serverRefreshErr?.message ||
          'Your Gmail refresh token expired (7-day limit in Google Testing mode). Please reconnect Gmail.',
      },
    });
  }

  if (!accessToken) {
    return Response.json({
      success: true,
      data: {
        status: 'disconnected',
        errorCode: 'DISCONNECTED',
        statusLabel: 'Ready to Connect',
        connected: false,
        tokenSource: 'none',
        oauthServerConfigured: cfg.configured,
        missingSecrets: cfg.missingVars,
        redirectUri,
        scope: GMAIL_READONLY_SCOPE,
        email: null,
        message: cfg.configured
          ? 'Gmail is ready to connect. Click Connect Gmail with Google for instant read-only syncing (or use optional Server OAuth for background refresh).'
          : 'Gmail is ready to connect directly with your Google account (read-only). Click "Connect Gmail with Google" below to start syncing immediately.',
      },
    });
  }

  // Probe Gmail API profile first with backoff using Authorization: Bearer <token>.
  // /profile is the authoritative check that the token is valid and gmail.readonly is active.
  const probe = await fetchGmailJsonWithBackoff(accessToken, '/profile');
  if (probe.ok && probe.data?.emailAddress) {
    // Also verify granted scope cleanly via POST tokeninfo (non-blocking if tokeninfo has a hiccup)
    const scopeCheck = await verifyGoogleAccessTokenScopes(accessToken);
    if (scopeCheck.checked && scopeCheck.valid && !scopeCheck.hasGmailReadonly) {
      return Response.json({
        success: true,
        data: {
          status: 'scope_missing',
          errorCode: 'SCOPE_MISSING',
          statusLabel: 'Scope Missing (403)',
          connected: false,
          tokenSource,
          oauthServerConfigured: cfg.configured,
          missingSecrets: cfg.missingVars,
          redirectUri,
          scope: scopeCheck.scope || '',
          email: scopeCheck.email || String(probe.data.emailAddress),
          tokenScopeValid: false,
          expiresInSec: scopeCheck.expiresInSec,
          audienceProjectNumber: scopeCheck.audienceProjectNumber,
          httpStatus: 403,
          googleReason: 'scope_missing',
          message:
            'Google sign-in succeeded, but the read-only Gmail permission (gmail.readonly) was not granted. Click Connect Gmail again and check the Gmail access permission box.',
          consoleAction:
            'Ensure https://www.googleapis.com/auth/gmail.readonly is added under Google Cloud Console -> Google Auth Platform -> Data Access.',
        },
      });
    }

    return Response.json({
      success: true,
      data: {
        status: 'connected',
        errorCode: null,
        statusLabel: 'Connected (Read-Only)',
        connected: true,
        tokenSource,
        oauthServerConfigured: cfg.configured,
        missingSecrets: cfg.missingVars,
        redirectUri,
        scope: scopeCheck.scope || storedMeta.scope || GMAIL_READONLY_SCOPE,
        tokenScopeValid: scopeCheck.hasGmailReadonly,
        expiresInSec: scopeCheck.expiresInSec,
        audienceProjectNumber: scopeCheck.audienceProjectNumber,
        email: String(probe.data.emailAddress),
        historyId: probe.data.historyId ? String(probe.data.historyId) : null,
        messagesTotal: probe.data.messagesTotal ?? null,
        connectedAt: storedMeta.connectedAt,
        message: `Connected to ${probe.data.emailAddress} with least-privilege read-only access.`,
      },
    });
  }

  // Transient Google / network 5xx errors MUST NOT clear a valid user session
  if (probe.status >= 500 || probe.status === 0) {
    return Response.json(
      {
        success: false,
        transient: true,
        errorCode: 'TRANSIENT_ERROR',
        httpStatus: probe.status || 503,
        googleReason: probe.status === 504 ? 'TIMEOUT' : 'UNAVAILABLE',
        message: 'Google Gmail API is temporarily unavailable. Keeping your session active and retrying.',
      },
      { status: 503 }
    );
  }

  const diag = classifyGmailApiError(probe.status, probe.data);
  const labels: Record<string, string> = {
    token_expired: 'Token Expired',
    not_test_user: 'User Not in Test Users (403)',
    api_not_enabled: 'Gmail API Not Enabled (403)',
    scope_missing: 'Scope Missing (403)',
    rate_limited: 'Rate Limited (429)',
    project_mismatch: 'Google Cloud Project Mismatch (403)',
    unknown_error: `Gmail Error (HTTP ${probe.status})`,
  };
  const errorCodes: Record<string, string> = {
    token_expired: 'TOKEN_EXPIRED',
    not_test_user: 'NOT_TEST_USER',
    api_not_enabled: 'API_NOT_ENABLED',
    scope_missing: 'SCOPE_MISSING',
    rate_limited: 'RATE_LIMITED',
    project_mismatch: 'PROJECT_MISMATCH',
    unknown_error: 'UNKNOWN_ERROR',
  };

  return Response.json({
    success: true,
    data: {
      status: diag.diagnosis,
      errorCode: errorCodes[diag.diagnosis] || 'UNKNOWN_ERROR',
      statusLabel: labels[diag.diagnosis] || `Gmail Error (HTTP ${probe.status})`,
      connected: false,
      transient: diag.diagnosis === 'rate_limited',
      tokenSource,
      oauthServerConfigured: cfg.configured,
      missingSecrets: cfg.missingVars,
      redirectUri,
      scope: storedMeta.scope || GMAIL_READONLY_SCOPE,
      email: resolvedEmail,
      httpStatus: diag.httpStatus,
      googleReason: diag.googleReason,
      googleStatus: diag.googleStatus,
      message: diag.userMessage,
      consoleAction: diag.consoleAction,
    },
  });
}
