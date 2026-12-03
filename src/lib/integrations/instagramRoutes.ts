/**
 * Express route registration for READ-ONLY Instagram Login OAuth, Meta Webhooks,
 * encrypted message viewer APIs, sender trust controls, retention cleanup, and TEST simulator.
 *
 * Registration order in server.ts:
 * 1) registerInstagramWebhookRoutes(app) — MUST run BEFORE express.json() so POST /api/v1/webhooks/instagram
 *    verifies X-Hub-Signature-256 against the exact raw HTTP body bytes.
 * 2) registerInstagramApiRoutes(app) — runs AFTER express.json() for authenticated user endpoints.
 */

import express from 'express';
import { verifySessionToken, type AuthenticatedRequestUser } from '../auth/requestAuth.js';
import { encryptSecret } from './connectionsStore.js';
import {
  buildInstagramOAuthAuthorizeUrl,
  exchangeForLongLivedInstagramToken,
  exchangeInstagramCodeForToken,
  fetchInstagramAccountProfile,
  getInstagramEnvConfig,
  INSTAGRAM_READONLY_SCOPES,
  parseInstagramWebhookPayload,
  subscribeInstagramAppMessages,
  verifyInstagramWebhookChallenge,
  verifyInstagramWebhookSignature,
} from './instagramGraphClient.js';
import {
  cleanupExpiredInstagramMessages,
  consumeInstagramOAuthState,
  createInstagramOAuthState,
  deleteAllInstagramDataForUser,
  disconnectInstagramAccount,
  ensureFreshInstagramToken,
  getInstagramFullStatusPayload,
  INSTAGRAM_TEST_SAMPLES,
  listInstagramMessagesForThread,
  listInstagramSendersForUser,
  listInstagramThreadsForUser,
  markInstagramThreadRead,
  processVerifiedInstagramWebhookEvents,
  recordInstagramWebhookVerified,
  removeInstagramSenderTrustOverride,
  resubscribeInstagramAccount,
  saveInstagramAccountState,
  setInstagramSenderTrustLevel,
  triggerInstagramTestSimulation,
  updateInstagramUserSettings,
  verifyInstagramWebhookStatusForUser,
  type InstagramTestSampleId,
} from './instagramStore.js';

function authenticateExpressUser(
  req: express.Request,
  res: express.Response
): AuthenticatedRequestUser | null {
  const authHeader = typeof req.headers.authorization === 'string' ? req.headers.authorization : '';
  if (!authHeader.startsWith('Bearer ')) {
    res.status(401).json({
      success: false,
      message: 'Authentication required. Please sign in first.',
    });
    return null;
  }
  const token = authHeader.slice(7).trim();
  const user = verifySessionToken(token);
  if (!user) {
    res.status(401).json({
      success: false,
      message: 'Your session is invalid or expired. Please sign in again.',
    });
    return null;
  }
  return user;
}

function resolvePublicAppBaseUrl(req: express.Request): string {
  const envUrl = (process.env.APP_URL || '').trim().replace(/\/+$/, '');
  if (envUrl) return envUrl;
  const proto = (req.headers['x-forwarded-proto'] as string)?.split(',')[0]?.trim() || req.protocol || 'https';
  const host = (req.headers['x-forwarded-host'] as string)?.split(',')[0]?.trim() || req.get('host') || 'localhost:3000';
  return `${proto}://${host}`;
}

/**
 * Registers unauthenticated Meta Webhook endpoints BEFORE express.json() so raw body bytes
 * are preserved intact for timing-safe HMAC-SHA256 verification.
 */
export function registerInstagramWebhookRoutes(app: express.Express): void {
  // Meta Webhook Verification Handshake (GET)
  app.get('/api/v1/webhooks/instagram', (req, res) => {
    const mode = typeof req.query['hub.mode'] === 'string' ? req.query['hub.mode'] : null;
    const verifyToken =
      typeof req.query['hub.verify_token'] === 'string' ? req.query['hub.verify_token'] : null;
    const challenge =
      typeof req.query['hub.challenge'] === 'string' ? req.query['hub.challenge'] : null;

    const envCfg = getInstagramEnvConfig();
    const check = verifyInstagramWebhookChallenge(
      { mode, verifyToken, challenge },
      envCfg.verifyToken
    );

    if (!check.ok) {
      return res.status(check.status).type('text/plain').send(check.body);
    }

    recordInstagramWebhookVerified();
    return res.status(200).type('text/plain').send(check.body);
  });

  // Meta Webhook Event Receiver (POST) — raw body HMAC-SHA256 verification
  app.post(
    '/api/v1/webhooks/instagram',
    express.raw({ type: '*/*', limit: '512kb' }),
    (req, res) => {
      const envCfg = getInstagramEnvConfig();
      if (!envCfg.appSecret) {
        return res.status(503).json({
          success: false,
          message: 'INSTAGRAM_APP_SECRET is not configured on the server.',
        });
      }

      const rawBody = Buffer.isBuffer(req.body)
        ? req.body
        : Buffer.from(typeof req.body === 'string' ? req.body : '', 'utf8');

      const sigHeader =
        typeof req.headers['x-hub-signature-256'] === 'string'
          ? req.headers['x-hub-signature-256']
          : undefined;

      const signatureValid = verifyInstagramWebhookSignature(rawBody, sigHeader, envCfg.appSecret);
      if (!signatureValid) {
        return res.status(401).json({
          success: false,
          message: 'Invalid or missing X-Hub-Signature-256 signature.',
        });
      }

      let parsedBody: unknown;
      try {
        parsedBody = JSON.parse(rawBody.toString('utf8'));
      } catch {
        return res.status(400).json({
          success: false,
          message: 'Malformed JSON payload.',
        });
      }

      // Respond 200 immediately as required by Meta Webhooks, then process asynchronously
      res.status(200).json({ received: true });

      const parsed = parseInstagramWebhookPayload(parsedBody);
      if (parsed.events.length > 0) {
        void processVerifiedInstagramWebhookEvents(parsed.events).catch((err) => {
          console.error('[Instagram Webhook] Async processing error:', err?.message || 'unknown');
        });
      }
    }
  );
}

/**
 * Registers authenticated user-facing Instagram endpoints AFTER express.json().
 */
export function registerInstagramApiRoutes(app: express.Express): void {
  // Single-source-of-truth status + settings + counts summary + webhook URLs
  app.get('/api/v1/instagram/status', (req, res) => {
    const user = authenticateExpressUser(req, res);
    if (!user) return;
    const baseUrl = resolvePublicAppBaseUrl(req);
    const status = getInstagramFullStatusPayload(user.userId);
    res.json({
      success: true,
      data: {
        ...status,
        webhookCallbackUrl: `${baseUrl}/api/v1/webhooks/instagram`,
        oauthRedirectUri: `${baseUrl}/api/v1/instagram/oauth/callback`,
        requestedScopes: [...INSTAGRAM_READONLY_SCOPES],
        testSamples: Object.values(INSTAGRAM_TEST_SAMPLES).map((s) => ({
          id: s.id,
          label: s.label,
          description: s.description,
        })),
      },
    });
  });

  // Start Instagram Login OAuth flow (returns authorizeUrl to authenticated user)
  app.get('/api/v1/instagram/oauth/start', (req, res) => {
    const user = authenticateExpressUser(req, res);
    if (!user) return;
    const envCfg = getInstagramEnvConfig();
    if (!envCfg.appId || !envCfg.appSecret) {
      return res.status(400).json({
        success: false,
        code: 'INSTAGRAM_ENV_MISSING',
        missingEnvVars: envCfg.missing,
        message: `Instagram OAuth is not configured yet. Missing server secrets: ${envCfg.missing.join(', ')}. Add them in AI Studio Secrets first.`,
      });
    }

    const baseUrl = resolvePublicAppBaseUrl(req);
    const redirectUri = `${baseUrl}/api/v1/instagram/oauth/callback`;
    const returnTab =
      typeof req.query.returnTab === 'string' && req.query.returnTab.trim()
        ? req.query.returnTab.trim().slice(0, 32)
        : 'instagram';
    const stateToken = createInstagramOAuthState(user.userId, redirectUri, returnTab);
    const authorizeUrl = buildInstagramOAuthAuthorizeUrl({
      appId: envCfg.appId,
      redirectUri,
      state: stateToken,
    });

    res.json({
      success: true,
      data: {
        authorizeUrl,
        redirectUri,
        scopes: [...INSTAGRAM_READONLY_SCOPES],
      },
    });
  });

  // Instagram Login OAuth Callback (handles redirect from Instagram)
  app.get('/api/v1/instagram/oauth/callback', async (req, res) => {
    const code = typeof req.query.code === 'string' ? req.query.code.trim() : '';
    const stateToken = typeof req.query.state === 'string' ? req.query.state.trim() : '';
    const oauthError = typeof req.query.error === 'string' ? req.query.error.trim() : '';
    const oauthErrorReason =
      typeof req.query.error_description === 'string'
        ? req.query.error_description.trim()
        : typeof req.query.error_reason === 'string'
        ? req.query.error_reason.trim()
        : '';

    const stateRecord = stateToken ? consumeInstagramOAuthState(stateToken) : null;
    const redirectBase = `/?tab=${encodeURIComponent(stateRecord?.returnTab || 'instagram')}`;

    if (oauthError) {
      if (stateRecord) {
        saveInstagramAccountState({
          uid: stateRecord.uid,
          state: oauthError === 'access_denied' ? 'missing_permission' : 'error',
          stateMessage:
            oauthErrorReason ||
            'Instagram permission was declined or cancelled. Click Connect Instagram and approve the read-only permissions.',
          grantedScopes: [],
          webhookSubscribed: false,
          updatedAt: new Date().toISOString(),
        });
      }
      return res.redirect(`${redirectBase}&instagram_error=${encodeURIComponent(oauthError)}`);
    }

    if (!code || !stateRecord) {
      return res.redirect(`${redirectBase}&instagram_error=invalid_oauth_state`);
    }

    const envCfg = getInstagramEnvConfig();
    if (!envCfg.appId || !envCfg.appSecret) {
      return res.redirect(`${redirectBase}&instagram_error=missing_server_config`);
    }

    // 1. Exchange code for short-lived token
    const tokenRes = await exchangeInstagramCodeForToken({
      appId: envCfg.appId,
      appSecret: envCfg.appSecret,
      redirectUri: stateRecord.redirectUri,
      code,
    });

    const nowIso = new Date().toISOString();
    if (!tokenRes.ok || !tokenRes.accessToken) {
      saveInstagramAccountState({
        uid: stateRecord.uid,
        state: 'error',
        stateMessage: tokenRes.error || 'Could not exchange Instagram authorization code.',
        grantedScopes: [],
        webhookSubscribed: false,
        updatedAt: nowIso,
      });
      return res.redirect(`${redirectBase}&instagram_error=token_exchange_failed`);
    }

    // 2. Exchange for 60-day long-lived token
    const longLived = await exchangeForLongLivedInstagramToken({
      appSecret: envCfg.appSecret,
      shortLivedToken: tokenRes.accessToken,
    });

    const finalToken = longLived.ok && longLived.accessToken ? longLived.accessToken : tokenRes.accessToken;
    const expiresAt = new Date(
      Date.now() + (longLived.expiresInSec || 3600) * 1000
    ).toISOString();

    // 3. Check account profile & verify Professional (Business / Creator) account
    const profile = await fetchInstagramAccountProfile(finalToken);
    if (!profile.ok) {
      saveInstagramAccountState({
        uid: stateRecord.uid,
        state: profile.status === 403 ? 'missing_permission' : 'error',
        stateMessage: profile.error || 'Could not read Instagram account type.',
        grantedScopes: tokenRes.permissions || [...INSTAGRAM_READONLY_SCOPES],
        webhookSubscribed: false,
        updatedAt: nowIso,
      });
      return res.redirect(`${redirectBase}&instagram_error=profile_check_failed`);
    }

    if (!profile.isProfessional) {
      saveInstagramAccountState({
        uid: stateRecord.uid,
        state: 'needs_professional_account',
        stateMessage:
          'Meta only allows reading Instagram DMs for Professional (Business or Creator) accounts. Switch your Instagram account to Creator or Business (free in Instagram Settings → Account type and tools), then reconnect.',
        igUserId: profile.igUserId || tokenRes.userId,
        username: profile.username,
        displayName: profile.name,
        accountType: profile.accountType,
        grantedScopes: tokenRes.permissions || [],
        webhookSubscribed: false,
        updatedAt: nowIso,
      });
      return res.redirect(`${redirectBase}&instagram_state=needs_professional_account`);
    }

    // Check required permissions if Meta returned the granted list
    const granted = tokenRes.permissions && tokenRes.permissions.length > 0
      ? tokenRes.permissions
      : [...INSTAGRAM_READONLY_SCOPES];
    if (
      tokenRes.permissions &&
      tokenRes.permissions.length > 0 &&
      !tokenRes.permissions.includes('instagram_business_manage_messages')
    ) {
      saveInstagramAccountState({
        uid: stateRecord.uid,
        state: 'missing_permission',
        stateMessage:
          'The instagram_business_manage_messages read permission was not granted. Please reconnect and approve message reading permission.',
        igUserId: profile.igUserId || tokenRes.userId,
        username: profile.username,
        displayName: profile.name,
        accountType: profile.accountType,
        grantedScopes: granted,
        encryptedAccessToken: encryptSecret(finalToken),
        tokenExpiresAt: expiresAt,
        webhookSubscribed: false,
        updatedAt: nowIso,
      });
      return res.redirect(`${redirectBase}&instagram_state=missing_permission`);
    }

    // 4. Subscribe account to Meta "messages" webhook field
    const subRes = await subscribeInstagramAppMessages(finalToken);
    const nextState = subRes.ok ? 'connected' : 'webhook_not_verified';
    const nextMsg = subRes.ok
      ? `Connected @${profile.username || profile.igUserId} (read-only) and subscribed to Instagram message webhooks.`
      : `Connected @${profile.username || profile.igUserId}, but webhook subscription needs verification: ${subRes.error || 'Verify Callback URL in Meta App Dashboard and click Re-subscribe.'}`;

    saveInstagramAccountState({
      uid: stateRecord.uid,
      state: nextState,
      stateMessage: nextMsg,
      igUserId: profile.igUserId || tokenRes.userId,
      username: profile.username,
      displayName: profile.name,
      accountType: profile.accountType,
      grantedScopes: granted,
      encryptedAccessToken: encryptSecret(finalToken),
      tokenExpiresAt: expiresAt,
      webhookSubscribed: subRes.ok,
      connectedAt: nowIso,
      updatedAt: nowIso,
    });

    return res.redirect(`${redirectBase}&instagram_connected=1&instagram_state=${encodeURIComponent(nextState)}`);
  });

  // Re-subscribe account to messages webhook
  app.post('/api/v1/instagram/resubscribe', async (req, res) => {
    const user = authenticateExpressUser(req, res);
    if (!user) return;
    const result = await resubscribeInstagramAccount(user.userId);
    res.status(result.ok ? 200 : 400).json({
      success: result.ok,
      message: result.message,
      data: getInstagramFullStatusPayload(user.userId),
    });
  });

  // Refresh 60-day long-lived token
  app.post('/api/v1/instagram/refresh-token', async (req, res) => {
    const user = authenticateExpressUser(req, res);
    if (!user) return;
    const result = await ensureFreshInstagramToken(user.userId, true);
    res.status(result.ok ? 200 : 400).json({
      success: result.ok,
      message: result.ok
        ? 'Instagram long-lived token refreshed.'
        : result.message || 'Token refresh failed. Click Reconnect Instagram.',
      data: getInstagramFullStatusPayload(user.userId),
    });
  });

  // Disconnect Instagram account
  app.post('/api/v1/instagram/disconnect', (req, res) => {
    const user = authenticateExpressUser(req, res);
    if (!user) return;
    disconnectInstagramAccount(user.userId);
    res.json({
      success: true,
      message: 'Instagram disconnected. Stored access token has been removed.',
      data: getInstagramFullStatusPayload(user.userId),
    });
  });

  // Test webhook status & subscription health
  app.post('/api/v1/instagram/test-webhook', async (req, res) => {
    const user = authenticateExpressUser(req, res);
    if (!user) return;
    const result = await verifyInstagramWebhookStatusForUser(user.userId);
    res.json({
      success: true,
      data: result,
    });
  });

  // Server-side TEST simulator for the 5 required samples (a, b, c, d, e)
  app.post('/api/v1/instagram/simulate', async (req, res) => {
    const user = authenticateExpressUser(req, res);
    if (!user) return;
    const sampleId = String(req.body?.sampleId || 'b').trim().toLowerCase() as InstagramTestSampleId;
    if (!['a', 'b', 'c', 'd', 'e'].includes(sampleId)) {
      return res.status(400).json({
        success: false,
        message: 'Invalid sampleId. Expected one of: a, b, c, d, e.',
      });
    }
    const result = await triggerInstagramTestSimulation(user.userId, sampleId);
    res.json({
      success: true,
      message: `TEST event (${sampleId.toUpperCase()}) processed and delivered.`,
      data: {
        ...result,
        summary: getInstagramFullStatusPayload(user.userId).summary,
      },
    });
  });

  // List Instagram threads (conversations)
  app.get('/api/v1/instagram/threads', (req, res) => {
    const user = authenticateExpressUser(req, res);
    if (!user) return;
    const threads = listInstagramThreadsForUser(user.userId);
    const senders = listInstagramSendersForUser(user.userId);
    const status = getInstagramFullStatusPayload(user.userId);
    res.json({
      success: true,
      data: {
        threads,
        senders,
        summary: status.summary,
      },
    });
  });

  // Get decrypted messages for a specific conversation thread (owner only)
  app.get('/api/v1/instagram/threads/:senderId/messages', (req, res) => {
    const user = authenticateExpressUser(req, res);
    if (!user) return;
    const senderId = String(req.params.senderId || '').trim();
    if (!senderId || senderId.length > 128) {
      return res.status(400).json({ success: false, message: 'Invalid senderId.' });
    }
    const messages = listInstagramMessagesForThread(user.userId, senderId);
    res.json({
      success: true,
      data: {
        senderId,
        messages,
      },
    });
  });

  // Mark a thread read inside AegisNotify ONLY (never sends read receipt to Instagram)
  app.post('/api/v1/instagram/threads/:senderId/read', (req, res) => {
    const user = authenticateExpressUser(req, res);
    if (!user) return;
    const senderId = String(req.params.senderId || '').trim();
    const updated = markInstagramThreadRead(user.userId, senderId);
    res.json({
      success: true,
      data: { thread: updated },
    });
  });

  // Update sender trust level inside AegisNotify ONLY (trusted | muted | unknown)
  app.post('/api/v1/instagram/senders/:senderId/trust', (req, res) => {
    const user = authenticateExpressUser(req, res);
    if (!user) return;
    const senderId = String(req.params.senderId || '').trim();
    const trustLevel = String(req.body?.trustLevel || '').trim().toLowerCase();
    if (!['trusted', 'muted', 'unknown'].includes(trustLevel)) {
      return res.status(400).json({
        success: false,
        message: 'Invalid trustLevel. Must be "trusted", "muted", or "unknown".',
      });
    }
    const updated = setInstagramSenderTrustLevel(
      user.userId,
      senderId,
      trustLevel as 'trusted' | 'muted' | 'unknown'
    );
    if (!updated.sender) {
      return res.status(404).json({
        success: false,
        message: 'Sender not found.',
      });
    }
    res.json({
      success: true,
      message: `Sender marked as ${trustLevel} in AegisNotify (does not change Instagram).`,
      data: updated,
    });
  });

  // Remove sender from trust list
  app.delete('/api/v1/instagram/senders/:senderId', (req, res) => {
    const user = authenticateExpressUser(req, res);
    if (!user) return;
    const senderId = String(req.params.senderId || '').trim();
    const removed = removeInstagramSenderTrustOverride(user.userId, senderId);
    res.json({
      success: true,
      removed,
    });
  });

  // Update retention & threat detection settings
  app.patch('/api/v1/instagram/settings', (req, res) => {
    const user = authenticateExpressUser(req, res);
    if (!user) return;
    const body = req.body || {};
    const updated = updateInstagramUserSettings(user.userId, {
      retentionDays:
        body.retentionDays === 1 || body.retentionDays === 7 || body.retentionDays === 30
          ? body.retentionDays
          : undefined,
      threatDetectionEnabled:
        typeof body.threatDetectionEnabled === 'boolean' ? body.threatDetectionEnabled : undefined,
      alertOnUnknownSenders:
        typeof body.alertOnUnknownSenders === 'boolean' ? body.alertOnUnknownSenders : undefined,
      sensitivity:
        body.sensitivity === 'strict' || body.sensitivity === 'normal'
          ? body.sensitivity
          : undefined,
    });
    res.json({
      success: true,
      data: { settings: updated },
    });
  });

  // Run immediate retention cleanup for this user
  app.post('/api/v1/instagram/retention/cleanup', async (req, res) => {
    const user = authenticateExpressUser(req, res);
    if (!user) return;
    const stats = await cleanupExpiredInstagramMessages(user.userId);
    res.json({
      success: true,
      data: stats,
    });
  });

  // Delete ALL stored Instagram messages, threads, and senders for this user
  app.delete('/api/v1/instagram/messages', async (req, res) => {
    const user = authenticateExpressUser(req, res);
    if (!user) return;
    const stats = await deleteAllInstagramDataForUser(user.userId);
    res.json({
      success: true,
      message: 'All stored Instagram messages, conversations, and sender trust records deleted from AegisNotify.',
      data: stats,
    });
  });
}
