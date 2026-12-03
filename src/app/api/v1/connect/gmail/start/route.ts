import { authenticateUserRequest } from '../../../../../../lib/auth/requestAuth.js';
import { enforceRateLimit } from '../../../../../../lib/queue/worker.js';
import {
  createGmailPkceAuthorizationStart,
  getGoogleOAuthServerConfig,
  resolveGmailCallbackRedirectUri,
  GMAIL_READONLY_SCOPE,
} from '../../../../../../lib/integrations/gmailOAuthService.js';

export async function GET(request: Request) {
  const auth = authenticateUserRequest(request);
  if (!auth.ok || !auth.user) {
    return auth.response!;
  }

  const rate = await enforceRateLimit(`gmail_oauth_start:${auth.user.userId}`, 15, 60);
  if (!rate.allowed) {
    return Response.json(
      {
        success: false,
        error: 'Too Many Requests',
        message: 'Too many Gmail connection attempts. Please wait a minute and try again.',
      },
      { status: 429 }
    );
  }

  const redirectUri = resolveGmailCallbackRedirectUri(request);
  const cfg = getGoogleOAuthServerConfig();
  if (!cfg.configured) {
    return Response.json(
      {
        success: false,
        configured: false,
        error: 'MISSING_OAUTH_SECRETS',
        missingSecrets: cfg.missingVars,
        redirectUri,
        scope: GMAIL_READONLY_SCOPE,
        message: `Server-side Gmail OAuth requires ${cfg.missingVars.join(' and ')} in Settings > Secrets.`,
      },
      { status: 503 }
    );
  }

  try {
    const reqUrl = new URL(request.url);
    const returnTab = reqUrl.searchParams.get('returnTab') || 'gmail';
    const start = createGmailPkceAuthorizationStart({
      userId: auth.user.userId,
      redirectUri,
      returnTab,
    });

    return Response.json({
      success: true,
      configured: true,
      message: 'Gmail OAuth PKCE authorization URL ready.',
      data: {
        authUrl: start.authUrl,
        redirectUri: start.redirectUri,
        scope: GMAIL_READONLY_SCOPE,
      },
    });
  } catch (err: any) {
    return Response.json(
      {
        success: false,
        error: 'OAUTH_START_ERROR',
        message: err?.message || 'Unable to start Gmail authorization.',
      },
      { status: 500 }
    );
  }
}
