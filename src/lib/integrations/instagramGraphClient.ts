/**
 * Server-only Instagram API with Instagram Login (graph.instagram.com) client,
 * webhook HMAC-SHA256 signature verification, handshake validator, and event parser.
 *
 * STRICTLY READ-ONLY:
 * - Requests ONLY minimum read permissions: instagram_business_basic, instagram_business_manage_messages.
 * - Never calls any endpoint that sends, replies, deletes, blocks, reports, restricts, or marks messages as read.
 * - Never downloads attachment media bytes or logs access tokens / secrets / message plaintext.
 */

import crypto from 'crypto';
import type { InstagramAttachmentMeta } from './instagramThreatAnalyzer.js';

export const INSTAGRAM_API_VERSION = 'v21.0';
export const INSTAGRAM_READONLY_SCOPES = [
  'instagram_business_basic',
  'instagram_business_manage_messages',
] as const;

export interface ParsedInstagramWebhookEvent {
  recipientId: string;
  senderId: string;
  mid: string;
  timestampMs: number;
  text: string;
  attachments: InstagramAttachmentMeta[];
  isStoryReply: boolean;
  isReaction: boolean;
  reactionEmoji?: string;
}

export interface InstagramWebhookParseResult {
  events: ParsedInstagramWebhookEvent[];
  ignoredEchoCount: number;
  ignoredUnsupportedCount: number;
}

export interface InstagramSenderProfileLookup {
  senderId: string;
  username?: string;
  displayName?: string;
  followerCount?: number | null;
  isUserFollowBusiness?: boolean | null;
  isBusinessFollowUser?: boolean | null;
  isVerifiedUser?: boolean | null;
  fetchedFromApi: boolean;
}

/**
 * Timing-safe verification of Meta's X-Hub-Signature-256 header against the raw request body.
 * Format expected: "sha256=<64-hex-chars>".
 */
export function verifyInstagramWebhookSignature(
  rawBody: Buffer | string,
  signatureHeader: string | undefined | null,
  appSecret: string
): boolean {
  const secret = String(appSecret || '').trim();
  const header = String(signatureHeader || '').trim();
  if (!secret || !header || !header.startsWith('sha256=')) {
    return false;
  }

  const providedHex = header.slice('sha256='.length).trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(providedHex)) {
    return false;
  }

  const bodyBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(String(rawBody || ''), 'utf8');
  const expectedHex = crypto.createHmac('sha256', secret).update(bodyBuf).digest('hex');

  const providedBuf = Buffer.from(providedHex, 'hex');
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  if (providedBuf.length !== expectedBuf.length) {
    return false;
  }

  return crypto.timingSafeEqual(providedBuf, expectedBuf);
}

/**
 * Validates Meta's GET webhook verification challenge (hub.mode, hub.verify_token, hub.challenge).
 */
export function verifyInstagramWebhookChallenge(
  params: {
    mode?: string | null;
    verifyToken?: string | null;
    challenge?: string | null;
  },
  expectedVerifyToken: string
): { ok: boolean; status: number; body: string } {
  const expected = String(expectedVerifyToken || '').trim();
  const mode = String(params.mode || '').trim();
  const token = String(params.verifyToken || '').trim();
  const challenge = String(params.challenge || '');

  if (!expected) {
    return {
      ok: false,
      status: 503,
      body: 'INSTAGRAM_WEBHOOK_VERIFY_TOKEN is not configured on the server.',
    };
  }

  if (mode !== 'subscribe' || !token || !challenge) {
    return { ok: false, status: 403, body: 'Forbidden' };
  }

  const expectedBuf = Buffer.from(expected, 'utf8');
  const providedBuf = Buffer.from(token, 'utf8');
  if (
    expectedBuf.length !== providedBuf.length ||
    !crypto.timingSafeEqual(expectedBuf, providedBuf)
  ) {
    return { ok: false, status: 403, body: 'Forbidden' };
  }

  return { ok: true, status: 200, body: challenge };
}

function safeHostFromUrl(rawUrl: unknown): string | undefined {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return undefined;
  try {
    return new URL(rawUrl).hostname.toLowerCase();
  } catch {
    return undefined;
  }
}

function safeFilenameFromUrl(rawUrl: unknown): string | undefined {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return undefined;
  try {
    const u = new URL(rawUrl);
    const parts = u.pathname.split('/').filter(Boolean);
    const last = parts[parts.length - 1];
    if (last && last.length <= 160 && /\.[a-z0-9]{1,8}$/i.test(last)) {
      return decodeURIComponent(last).slice(0, 120);
    }
    return undefined;
  } catch {
    return undefined;
  }
}

/**
 * Parses Meta Instagram Messaging webhook payloads into clean, metadata-only normalized events.
 * Ignores echo messages (is_echo === true) so outbound messages from the connected account are skipped.
 */
export function parseInstagramWebhookPayload(payload: unknown): InstagramWebhookParseResult {
  const result: InstagramWebhookParseResult = {
    events: [],
    ignoredEchoCount: 0,
    ignoredUnsupportedCount: 0,
  };

  if (!payload || typeof payload !== 'object') {
    return result;
  }

  const root = payload as Record<string, any>;
  if (root.object && root.object !== 'instagram') {
    return result;
  }

  const entries = Array.isArray(root.entry) ? root.entry : [];
  for (const entry of entries) {
    const entryRecipientId = String(entry?.id || '').trim();
    const messagingList = Array.isArray(entry?.messaging) ? entry.messaging : [];

    for (const item of messagingList) {
      if (!item || typeof item !== 'object') {
        result.ignoredUnsupportedCount++;
        continue;
      }

      const senderId = String(item?.sender?.id || '').trim();
      const recipientId = String(item?.recipient?.id || entryRecipientId || '').trim();
      const rawTs = Number(item?.timestamp);
      const timestampMs =
        Number.isFinite(rawTs) && rawTs > 0
          ? rawTs < 10_000_000_000
            ? rawTs * 1000
            : rawTs
          : Date.now();

      if (!senderId || !recipientId) {
        result.ignoredUnsupportedCount++;
        continue;
      }

      // Standard message event
      if (item.message && typeof item.message === 'object') {
        if (item.message.is_echo === true) {
          result.ignoredEchoCount++;
          continue;
        }
        if (item.message.is_deleted === true) {
          result.ignoredUnsupportedCount++;
          continue;
        }

        const mid = String(item.message.mid || '').trim();
        if (!mid) {
          result.ignoredUnsupportedCount++;
          continue;
        }

        const text = typeof item.message.text === 'string' ? item.message.text : '';
        const rawAttachments = Array.isArray(item.message.attachments)
          ? item.message.attachments
          : [];
        // Metadata only — NEVER store or fetch raw media bytes or external CDN URLs directly for auto-render
        const attachments: InstagramAttachmentMeta[] = rawAttachments.slice(0, 10).map((att: any) => {
          const attUrl = att?.payload?.url;
          return {
            type: String(att?.type || 'attachment').slice(0, 32),
            name:
              typeof att?.payload?.title === 'string' && att.payload.title.trim()
                ? att.payload.title.trim().slice(0, 120)
                : safeFilenameFromUrl(attUrl),
            urlHost: safeHostFromUrl(attUrl),
          };
        });

        const isStoryReply = Boolean(item.message.reply_to?.story);

        result.events.push({
          recipientId,
          senderId,
          mid,
          timestampMs,
          text,
          attachments,
          isStoryReply,
          isReaction: false,
        });
        continue;
      }

      // Reaction event
      if (item.reaction && typeof item.reaction === 'object') {
        const action = String(item.reaction.action || 'react');
        if (action === 'unreact') {
          result.ignoredUnsupportedCount++;
          continue;
        }
        const targetMid = String(item.reaction.mid || '').trim();
        const emoji = String(item.reaction.emoji || item.reaction.reaction || '❤️').slice(0, 16);
        const syntheticMid = `react_${targetMid || timestampMs}_${senderId}`;
        result.events.push({
          recipientId,
          senderId,
          mid: syntheticMid,
          timestampMs,
          text: `Reacted ${emoji} to a message`,
          attachments: [],
          isStoryReply: false,
          isReaction: true,
          reactionEmoji: emoji,
        });
        continue;
      }

      result.ignoredUnsupportedCount++;
    }
  }

  return result;
}

export function getInstagramEnvConfig(): {
  appId: string;
  appSecret: string;
  verifyToken: string;
  missing: string[];
  configured: boolean;
} {
  const appId = (process.env.INSTAGRAM_APP_ID || '').trim();
  const appSecret = (process.env.INSTAGRAM_APP_SECRET || '').trim();
  const verifyToken = (process.env.INSTAGRAM_WEBHOOK_VERIFY_TOKEN || '').trim();
  const missing: string[] = [];
  if (!appId) missing.push('INSTAGRAM_APP_ID');
  if (!appSecret) missing.push('INSTAGRAM_APP_SECRET');
  if (!verifyToken) missing.push('INSTAGRAM_WEBHOOK_VERIFY_TOKEN');
  return {
    appId,
    appSecret,
    verifyToken,
    missing,
    configured: missing.length === 0,
  };
}

export function buildInstagramOAuthAuthorizeUrl(params: {
  appId: string;
  redirectUri: string;
  state: string;
}): string {
  const url = new URL('https://www.instagram.com/oauth/authorize');
  url.searchParams.set('enable_fb_login', '0');
  url.searchParams.set('force_authentication', '1');
  url.searchParams.set('client_id', params.appId);
  url.searchParams.set('redirect_uri', params.redirectUri);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('scope', INSTAGRAM_READONLY_SCOPES.join(','));
  url.searchParams.set('state', params.state);
  return url.toString();
}

export async function exchangeInstagramCodeForToken(params: {
  appId: string;
  appSecret: string;
  redirectUri: string;
  code: string;
}): Promise<{
  ok: boolean;
  accessToken?: string;
  userId?: string;
  permissions?: string[];
  error?: string;
}> {
  const form = new URLSearchParams({
    client_id: params.appId,
    client_secret: params.appSecret,
    grant_type: 'authorization_code',
    redirect_uri: params.redirectUri,
    code: params.code,
  });

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12_000);
  try {
    const res = await fetch('https://api.instagram.com/oauth/access_token', {
      method: 'POST',
      signal: controller.signal,
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString(),
    });
    const json = (await res.json().catch(() => null)) as any;
    if (!res.ok || !json?.access_token) {
      return {
        ok: false,
        error:
          json?.error_message ||
          json?.error?.message ||
          `Instagram token exchange failed (HTTP ${res.status}).`,
      };
    }
    const permissions = Array.isArray(json.permissions)
      ? json.permissions.map(String)
      : typeof json.permissions === 'string'
      ? json.permissions.split(',').map((s: string) => s.trim()).filter(Boolean)
      : [];
    return {
      ok: true,
      accessToken: String(json.access_token),
      userId: json.user_id ? String(json.user_id) : undefined,
      permissions,
    };
  } catch (err: any) {
    return {
      ok: false,
      error: err?.name === 'AbortError' ? 'Timed out reaching Instagram OAuth.' : 'Network error reaching Instagram OAuth.',
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function exchangeForLongLivedInstagramToken(params: {
  appSecret: string;
  shortLivedToken: string;
}): Promise<{
  ok: boolean;
  accessToken?: string;
  expiresInSec?: number;
  error?: string;
}> {
  const url = new URL('https://graph.instagram.com/access_token');
  url.searchParams.set('grant_type', 'ig_exchange_token');
  url.searchParams.set('client_secret', params.appSecret);
  url.searchParams.set('access_token', params.shortLivedToken);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12_000);
  try {
    const res = await fetch(url.toString(), { signal: controller.signal });
    const json = (await res.json().catch(() => null)) as any;
    if (!res.ok || !json?.access_token) {
      return {
        ok: false,
        error:
          json?.error?.message ||
          `Could not exchange for 60-day Instagram token (HTTP ${res.status}).`,
      };
    }
    return {
      ok: true,
      accessToken: String(json.access_token),
      expiresInSec: Number(json.expires_in) || 60 * 24 * 3600,
    };
  } catch {
    return { ok: false, error: 'Network error exchanging long-lived Instagram token.' };
  } finally {
    clearTimeout(timer);
  }
}

export async function refreshLongLivedInstagramToken(accessToken: string): Promise<{
  ok: boolean;
  accessToken?: string;
  expiresInSec?: number;
  error?: string;
}> {
  const url = new URL('https://graph.instagram.com/refresh_access_token');
  url.searchParams.set('grant_type', 'ig_refresh_token');
  url.searchParams.set('access_token', accessToken);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12_000);
  try {
    const res = await fetch(url.toString(), { signal: controller.signal });
    const json = (await res.json().catch(() => null)) as any;
    if (!res.ok || !json?.access_token) {
      return {
        ok: false,
        error:
          json?.error?.message ||
          `Instagram token refresh failed (HTTP ${res.status}). Please reconnect Instagram.`,
      };
    }
    return {
      ok: true,
      accessToken: String(json.access_token),
      expiresInSec: Number(json.expires_in) || 60 * 24 * 3600,
    };
  } catch {
    return { ok: false, error: 'Network error refreshing Instagram token.' };
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchInstagramAccountProfile(accessToken: string): Promise<{
  ok: boolean;
  igUserId?: string;
  username?: string;
  name?: string;
  accountType?: string;
  isProfessional?: boolean;
  error?: string;
  status?: number;
}> {
  const url = new URL(`https://graph.instagram.com/${INSTAGRAM_API_VERSION}/me`);
  url.searchParams.set('fields', 'user_id,id,username,name,account_type');
  url.searchParams.set('access_token', accessToken);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12_000);
  try {
    const res = await fetch(url.toString(), { signal: controller.signal });
    const json = (await res.json().catch(() => null)) as any;
    if (!res.ok || !json) {
      return {
        ok: false,
        status: res.status,
        error:
          json?.error?.message || `Could not read Instagram account profile (HTTP ${res.status}).`,
      };
    }
    const accountType = String(json.account_type || '').toUpperCase();
    const isProfessional =
      accountType === 'BUSINESS' ||
      accountType === 'MEDIA_CREATOR' ||
      accountType === 'CREATOR';
    return {
      ok: true,
      igUserId: String(json.user_id || json.id || '').trim(),
      username: json.username ? String(json.username) : undefined,
      name: json.name ? String(json.name) : undefined,
      accountType: accountType || 'UNKNOWN',
      isProfessional,
    };
  } catch {
    return { ok: false, error: 'Network error reading Instagram account profile.' };
  } finally {
    clearTimeout(timer);
  }
}

export async function subscribeInstagramAppMessages(accessToken: string): Promise<{
  ok: boolean;
  error?: string;
  status?: number;
}> {
  const url = new URL(`https://graph.instagram.com/${INSTAGRAM_API_VERSION}/me/subscribed_apps`);
  url.searchParams.set('subscribed_fields', 'messages');
  url.searchParams.set('access_token', accessToken);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12_000);
  try {
    const res = await fetch(url.toString(), {
      method: 'POST',
      signal: controller.signal,
    });
    const json = (await res.json().catch(() => null)) as any;
    if (!res.ok || json?.success === false) {
      return {
        ok: false,
        status: res.status,
        error:
          json?.error?.message ||
          `Could not subscribe to Instagram message webhooks (HTTP ${res.status}).`,
      };
    }
    return { ok: true };
  } catch {
    return { ok: false, error: 'Network error subscribing Instagram message webhooks.' };
  } finally {
    clearTimeout(timer);
  }
}

export async function getInstagramSubscribedApps(accessToken: string): Promise<{
  ok: boolean;
  hasMessagesField: boolean;
  error?: string;
  status?: number;
}> {
  const url = new URL(`https://graph.instagram.com/${INSTAGRAM_API_VERSION}/me/subscribed_apps`);
  url.searchParams.set('access_token', accessToken);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12_000);
  try {
    const res = await fetch(url.toString(), { signal: controller.signal });
    const json = (await res.json().catch(() => null)) as any;
    if (!res.ok) {
      return {
        ok: false,
        hasMessagesField: false,
        status: res.status,
        error: json?.error?.message || `Failed to inspect subscribed_apps (HTTP ${res.status}).`,
      };
    }
    const list = Array.isArray(json?.data) ? json.data : [];
    const hasMessagesField = list.some((app: any) => {
      const fields = Array.isArray(app?.subscribed_fields) ? app.subscribed_fields : [];
      return fields.includes('messages');
    });
    return { ok: true, hasMessagesField };
  } catch {
    return {
      ok: false,
      hasMessagesField: false,
      error: 'Network error checking Instagram webhook subscription.',
    };
  } finally {
    clearTimeout(timer);
  }
}

// Short-lived in-memory cache for sender profile lookups (never stores profile photos in Firestore)
const senderProfileCache = new Map<
  string,
  { expiresAt: number; profile: InstagramSenderProfileLookup }
>();
const SENDER_CACHE_TTL_MS = 15 * 60 * 1000;

/**
 * Fetches allowed sender profile fields from Instagram Messaging User Profile API
 * with TTL caching and bounded 429 exponential backoff. Falls back to IGSID on failure.
 */
export async function fetchInstagramSenderProfile(
  senderId: string,
  accessToken: string | null | undefined
): Promise<InstagramSenderProfileLookup> {
  const cleanId = String(senderId || '').trim();
  const fallback: InstagramSenderProfileLookup = {
    senderId: cleanId,
    fetchedFromApi: false,
  };
  if (!cleanId || !accessToken) {
    return fallback;
  }

  const cached = senderProfileCache.get(cleanId);
  if (cached && cached.expiresAt > Date.now()) {
    return cached.profile;
  }

  const fields =
    'name,username,follower_count,is_user_follow_business,is_business_follow_user,is_verified_user';
  const url = new URL(`https://graph.instagram.com/${INSTAGRAM_API_VERSION}/${encodeURIComponent(cleanId)}`);
  url.searchParams.set('fields', fields);
  url.searchParams.set('access_token', accessToken);

  for (let attempt = 0; attempt < 3; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8_000);
    try {
      const res = await fetch(url.toString(), { signal: controller.signal });
      if (res.status === 429 && attempt < 2) {
        clearTimeout(timer);
        await new Promise((r) => setTimeout(r, 400 * Math.pow(2, attempt)));
        continue;
      }
      if (!res.ok) {
        return fallback;
      }
      const json = (await res.json().catch(() => null)) as any;
      if (!json || typeof json !== 'object') {
        return fallback;
      }
      const profile: InstagramSenderProfileLookup = {
        senderId: cleanId,
        username: typeof json.username === 'string' && json.username.trim() ? json.username.trim() : undefined,
        displayName: typeof json.name === 'string' && json.name.trim() ? json.name.trim() : undefined,
        followerCount:
          typeof json.follower_count === 'number' && Number.isFinite(json.follower_count)
            ? json.follower_count
            : null,
        isUserFollowBusiness:
          typeof json.is_user_follow_business === 'boolean' ? json.is_user_follow_business : null,
        isBusinessFollowUser:
          typeof json.is_business_follow_user === 'boolean' ? json.is_business_follow_user : null,
        isVerifiedUser:
          typeof json.is_verified_user === 'boolean' ? json.is_verified_user : null,
        fetchedFromApi: true,
      };
      senderProfileCache.set(cleanId, {
        expiresAt: Date.now() + SENDER_CACHE_TTL_MS,
        profile,
      });
      if (senderProfileCache.size > 500) {
        const firstKey = senderProfileCache.keys().next().value;
        if (firstKey) senderProfileCache.delete(firstKey);
      }
      return profile;
    } catch {
      return fallback;
    } finally {
      clearTimeout(timer);
    }
  }

  return fallback;
}
