/**
 * Server-only encrypted Instagram messaging store, single-source-of-truth state machine,
 * webhook event ingestion pipeline, retention cleaner, and 5-sample TEST simulator.
 *
 * Security & Privacy guarantees:
 * - Access tokens AND message bodies are encrypted at rest with AES-256-GCM (via connectionsStore.ts).
 * - Message text is NEVER logged to console or stored in instagramSenders.
 * - Attachments store metadata ONLY (type, name, host) — never raw bytes or auto-loaded URLs.
 * - Strictly READ-ONLY: zero code paths ever send, reply, delete, block, report, or modify Instagram.
 * - Mirrors to Firestore users/{uid}/instagramMessages/{mid}, instagramThreads/{senderId},
 *   and instagramSenders/{senderId} when Firebase Admin credentials are authorized.
 */

import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { encryptSecret, decryptSecret } from './connectionsStore.js';
import {
  analyzeInstagramMessageThreat,
  buildSafeInstagramAlertPreview,
  classifyInstagramSenderTrust,
  type InstagramAttachmentMeta,
  type InstagramRiskLevel,
  type InstagramSenderTrustLevel,
  type InstagramSensitivity,
  type InstagramThreatResult,
} from './instagramThreatAnalyzer.js';
import {
  fetchInstagramSenderProfile,
  getInstagramEnvConfig,
  getInstagramSubscribedApps,
  refreshLongLivedInstagramToken,
  subscribeInstagramAppMessages,
  type ParsedInstagramWebhookEvent,
} from './instagramGraphClient.js';
import { checkUrlsWithSafeBrowsing, getThreatIntelConfigStatus } from './threatIntelService.js';
import { emitRealtimeAppAlert } from './realtimeIngestHelper.js';
import {
  deleteAllInstagramUserDocsFromFirestore,
  deleteExpiredInstagramDocsFromFirestore,
  deleteInstagramSenderFromFirestore,
  getInstagramFirestoreAdminStatus,
  mirrorInstagramMessageToFirestore,
  mirrorInstagramSenderToFirestore,
  mirrorInstagramThreadToFirestore,
} from './instagramFirestoreAdmin.js';

export type InstagramConnectionState =
  | 'disconnected'
  | 'connected'
  | 'needs_professional_account'
  | 'missing_permission'
  | 'webhook_not_verified'
  | 'token_expired'
  | 'error';

export type InstagramRetentionDays = 1 | 7 | 30;

export interface InstagramUserSettings {
  retentionDays: InstagramRetentionDays;
  threatDetectionEnabled: boolean;
  alertOnUnknownSenders: boolean;
  sensitivity: InstagramSensitivity;
}

export interface StoredInstagramAccount {
  uid: string;
  state: InstagramConnectionState;
  stateMessage: string;
  igUserId?: string;
  username?: string;
  displayName?: string;
  accountType?: string;
  grantedScopes: string[];
  encryptedAccessToken?: string;
  tokenExpiresAt?: string;
  webhookSubscribed: boolean;
  webhookVerifiedAt?: string;
  lastWebhookReceivedAt?: string;
  connectedAt?: string;
  updatedAt: string;
}

export interface StoredInstagramMessage {
  mid: string;
  uid: string;
  senderId: string;
  senderUsername?: string;
  senderDisplayName?: string;
  recipientId: string;
  timestampMs: number;
  receivedAt: string;
  expiresAt: string;
  /** AES-256-GCM encrypted message body (never stored in plaintext on disk or Firestore). */
  encryptedText: string;
  attachments: InstagramAttachmentMeta[];
  isStoryReply: boolean;
  isReaction: boolean;
  isTest: boolean;
  testSampleId?: string;
  trustLevel: InstagramSenderTrustLevel;
  riskLevel: InstagramRiskLevel;
  riskScore: number;
  riskLabel: string;
  reasons: string[];
  senderSignals: string[];
  contentSignals: string[];
  safeBrowsingChecked: boolean;
  safeBrowsingMatches: string[];
  isSensitiveSextortion: boolean;
  recommendedActions: string[];
}

export interface DecryptedInstagramMessageView
  extends Omit<StoredInstagramMessage, 'encryptedText'> {
  text: string;
}

export interface StoredInstagramThread {
  uid: string;
  senderId: string;
  senderUsername?: string;
  senderDisplayName?: string;
  lastMessageMid: string;
  lastMessagePreview: string;
  lastMessageAt: string;
  unreadCount: number;
  read: boolean;
  trustLevel: InstagramSenderTrustLevel;
  riskLevel: InstagramRiskLevel;
  riskLabel: string;
  isSensitiveSextortion: boolean;
  hasTestMessages: boolean;
  messageCount: number;
  updatedAt: string;
}

/**
 * Privacy-minimal sender metadata ONLY:
 * NEVER stores message text or profile photos.
 */
export interface StoredInstagramSender {
  uid: string;
  senderId: string;
  username?: string;
  displayName?: string;
  firstSeenAt: string;
  lastSeenAt: string;
  messageCount: number;
  trustLevel: InstagramSenderTrustLevel;
  userOverrideTrust?: 'trusted' | 'muted' | 'unknown' | null;
  lastRiskLevel: InstagramRiskLevel;
  followerCount?: number | null;
  isUserFollowBusiness?: boolean | null;
  isBusinessFollowUser?: boolean | null;
  isVerifiedUser?: boolean | null;
  updatedAt: string;
}

interface PersistedInstagramState {
  accounts: Record<string, StoredInstagramAccount>;
  settings: Record<string, InstagramUserSettings>;
  messages: Record<string, StoredInstagramMessage[]>; // keyed by uid
  threads: Record<string, Record<string, StoredInstagramThread>>; // uid -> senderId -> thread
  senders: Record<string, Record<string, StoredInstagramSender>>; // uid -> senderId -> sender
  igRecipientToUid: Record<string, string>; // igUserId -> uid
  webhookLastVerifiedAt?: string;
  webhookLastEventAt?: string;
}

const DEFAULT_SETTINGS: InstagramUserSettings = {
  retentionDays: 7,
  threatDetectionEnabled: true,
  alertOnUnknownSenders: true,
  sensitivity: 'normal',
};

const STORE_FILE = path.join(process.cwd(), '.aegis-instagram-store.json');

// Short-lived CSRF states for Instagram OAuth redirects
const oauthStateMap = new Map<
  string,
  { uid: string; redirectUri: string; returnTab: string; expiresAt: number }
>();

// Recent timestamps per (uid, senderId) for burst-rate detection
const senderBurstTimestamps = new Map<string, number[]>();

let state: PersistedInstagramState = {
  accounts: {},
  settings: {},
  messages: {},
  threads: {},
  senders: {},
  igRecipientToUid: {},
};

let persistenceLoaded = false;

function loadStoreFromDisk(): void {
  if (persistenceLoaded) return;
  persistenceLoaded = true;
  try {
    if (!fs.existsSync(STORE_FILE)) return;
    const raw = fs.readFileSync(STORE_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object') {
      state = {
        accounts: parsed.accounts || {},
        settings: parsed.settings || {},
        messages: parsed.messages || {},
        threads: parsed.threads || {},
        senders: parsed.senders || {},
        igRecipientToUid: parsed.igRecipientToUid || {},
        webhookLastVerifiedAt: parsed.webhookLastVerifiedAt,
        webhookLastEventAt: parsed.webhookLastEventAt,
      };
    }
  } catch {
    // Start fresh if file is missing or unreadable
  }
}

function saveStoreToDisk(): void {
  try {
    const tmp = `${STORE_FILE}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(state, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, STORE_FILE);
  } catch {
    // Non-fatal in read-only filesystems
  }
}

/** Test-only helper to isolate unit tests without touching disk. */
export function resetInstagramStoreForTests(): void {
  persistenceLoaded = true;
  state = {
    accounts: {},
    settings: {},
    messages: {},
    threads: {},
    senders: {},
    igRecipientToUid: {},
  };
  senderBurstTimestamps.clear();
  oauthStateMap.clear();
}

export function createInstagramOAuthState(
  uid: string,
  redirectUri: string,
  returnTab = 'instagram'
): string {
  const token = crypto.randomBytes(24).toString('base64url');
  oauthStateMap.set(token, {
    uid,
    redirectUri,
    returnTab,
    expiresAt: Date.now() + 10 * 60 * 1000,
  });
  return token;
}

export function consumeInstagramOAuthState(
  token: string
): { uid: string; redirectUri: string; returnTab: string } | null {
  const entry = oauthStateMap.get(token);
  if (!entry) return null;
  oauthStateMap.delete(token);
  if (entry.expiresAt < Date.now()) return null;
  return { uid: entry.uid, redirectUri: entry.redirectUri, returnTab: entry.returnTab };
}

export function recordInstagramWebhookVerified(): void {
  loadStoreFromDisk();
  const nowIso = new Date().toISOString();
  state.webhookLastVerifiedAt = nowIso;
  for (const acc of Object.values(state.accounts)) {
    acc.webhookVerifiedAt = nowIso;
    if (acc.state === 'webhook_not_verified' && acc.webhookSubscribed && acc.encryptedAccessToken) {
      acc.state = 'connected';
      acc.stateMessage = 'Instagram connected and receiving message webhooks.';
      acc.updatedAt = nowIso;
    }
  }
  saveStoreToDisk();
}

export function getInstagramUserSettings(uid: string): InstagramUserSettings {
  loadStoreFromDisk();
  return { ...DEFAULT_SETTINGS, ...(state.settings[uid] || {}) };
}

export function updateInstagramUserSettings(
  uid: string,
  patch: Partial<InstagramUserSettings>
): InstagramUserSettings {
  loadStoreFromDisk();
  const current = getInstagramUserSettings(uid);
  const next: InstagramUserSettings = {
    retentionDays:
      patch.retentionDays === 1 || patch.retentionDays === 7 || patch.retentionDays === 30
        ? patch.retentionDays
        : current.retentionDays,
    threatDetectionEnabled:
      typeof patch.threatDetectionEnabled === 'boolean'
        ? patch.threatDetectionEnabled
        : current.threatDetectionEnabled,
    alertOnUnknownSenders:
      typeof patch.alertOnUnknownSenders === 'boolean'
        ? patch.alertOnUnknownSenders
        : current.alertOnUnknownSenders,
    sensitivity:
      patch.sensitivity === 'strict' || patch.sensitivity === 'normal'
        ? patch.sensitivity
        : current.sensitivity,
  };
  state.settings[uid] = next;
  saveStoreToDisk();
  return next;
}

export function getInstagramAccountRecord(uid: string): StoredInstagramAccount {
  loadStoreFromDisk();
  const existing = state.accounts[uid];
  if (existing) return existing;
  return {
    uid,
    state: 'disconnected',
    stateMessage: 'Instagram is not connected yet.',
    grantedScopes: [],
    webhookSubscribed: false,
    updatedAt: new Date().toISOString(),
  };
}

export function saveInstagramAccountState(account: StoredInstagramAccount): StoredInstagramAccount {
  loadStoreFromDisk();
  state.accounts[account.uid] = account;
  if (account.igUserId) {
    state.igRecipientToUid[account.igUserId] = account.uid;
  }
  saveStoreToDisk();
  return account;
}

export function mapInstagramRecipientToUid(recipientId: string): string | null {
  loadStoreFromDisk();
  const clean = String(recipientId || '').trim();
  if (!clean) return null;
  if (state.igRecipientToUid[clean]) {
    return state.igRecipientToUid[clean];
  }
  for (const acc of Object.values(state.accounts)) {
    if (acc.igUserId === clean) {
      state.igRecipientToUid[clean] = acc.uid;
      return acc.uid;
    }
  }
  return null;
}

export function disconnectInstagramAccount(uid: string): StoredInstagramAccount {
  loadStoreFromDisk();
  const existing = state.accounts[uid];
  if (existing?.igUserId && state.igRecipientToUid[existing.igUserId] === uid) {
    delete state.igRecipientToUid[existing.igUserId];
  }
  const cleared: StoredInstagramAccount = {
    uid,
    state: 'disconnected',
    stateMessage: 'Instagram disconnected. Stored access token removed.',
    grantedScopes: [],
    webhookSubscribed: false,
    updatedAt: new Date().toISOString(),
  };
  state.accounts[uid] = cleared;
  saveStoreToDisk();
  return cleared;
}

/**
 * Refreshes the user's 60-day long-lived token if it expires within 7 days (or when forced).
 * Marks the account as `token_expired` if Instagram rejects the refresh.
 */
export async function ensureFreshInstagramToken(
  uid: string,
  force = false
): Promise<{ ok: boolean; accessToken?: string; account: StoredInstagramAccount; message?: string }> {
  loadStoreFromDisk();
  const acc = getInstagramAccountRecord(uid);
  if (!acc.encryptedAccessToken) {
    return { ok: false, account: acc, message: 'Instagram is not connected.' };
  }

  let currentToken: string;
  try {
    currentToken = decryptSecret(acc.encryptedAccessToken);
  } catch {
    acc.state = 'token_expired';
    acc.stateMessage =
      'Your saved Instagram token could not be unlocked (encryption key changed). Click Reconnect Instagram.';
    acc.updatedAt = new Date().toISOString();
    saveStoreToDisk();
    return { ok: false, account: acc, message: acc.stateMessage };
  }

  const expiresMs = acc.tokenExpiresAt ? new Date(acc.tokenExpiresAt).getTime() : 0;
  const needsRefresh =
    force || (expiresMs > 0 && expiresMs - Date.now() < 7 * 24 * 60 * 60 * 1000);

  if (!needsRefresh) {
    return { ok: true, accessToken: currentToken, account: acc };
  }

  const refreshed = await refreshLongLivedInstagramToken(currentToken);
  if (!refreshed.ok || !refreshed.accessToken) {
    acc.state = 'token_expired';
    acc.stateMessage =
      refreshed.error || 'Your Instagram access token expired. Click Reconnect Instagram.';
    acc.updatedAt = new Date().toISOString();
    saveStoreToDisk();
    return { ok: false, account: acc, message: acc.stateMessage };
  }

  acc.encryptedAccessToken = encryptSecret(refreshed.accessToken);
  acc.tokenExpiresAt = new Date(
    Date.now() + (refreshed.expiresInSec || 60 * 24 * 3600) * 1000
  ).toISOString();
  if (acc.state === 'token_expired') {
    acc.state = acc.webhookSubscribed ? 'connected' : 'webhook_not_verified';
    acc.stateMessage = acc.webhookSubscribed
      ? 'Instagram token refreshed and connection is active.'
      : 'Token refreshed, but message webhooks still need verification.';
  }
  acc.updatedAt = new Date().toISOString();
  saveStoreToDisk();
  return { ok: true, accessToken: refreshed.accessToken, account: acc };
}

export async function resubscribeInstagramAccount(uid: string): Promise<{
  ok: boolean;
  account: StoredInstagramAccount;
  message: string;
}> {
  const tokenRes = await ensureFreshInstagramToken(uid, false);
  if (!tokenRes.ok || !tokenRes.accessToken) {
    return {
      ok: false,
      account: tokenRes.account,
      message: tokenRes.message || 'Connect Instagram first before subscribing to webhooks.',
    };
  }

  const subRes = await subscribeInstagramAppMessages(tokenRes.accessToken);
  const acc = getInstagramAccountRecord(uid);
  const nowIso = new Date().toISOString();

  if (!subRes.ok) {
    if (subRes.status === 401) {
      acc.state = 'token_expired';
    } else if (subRes.status === 403) {
      acc.state = 'missing_permission';
    } else {
      acc.state = 'webhook_not_verified';
    }
    acc.webhookSubscribed = false;
    acc.stateMessage =
      subRes.error || 'Could not subscribe this Instagram account to message webhooks.';
    acc.updatedAt = nowIso;
    saveStoreToDisk();
    return { ok: false, account: acc, message: acc.stateMessage };
  }

  acc.webhookSubscribed = true;
  acc.state = 'connected';
  acc.stateMessage = 'Subscribed to Instagram message webhooks (read-only).';
  acc.updatedAt = nowIso;
  saveStoreToDisk();
  return { ok: true, account: acc, message: acc.stateMessage };
}

export async function verifyInstagramWebhookStatusForUser(uid: string): Promise<{
  ok: boolean;
  webhookConfigured: boolean;
  webhookVerifiedAt: string | null;
  lastWebhookReceivedAt: string | null;
  subscribedOnMeta: boolean;
  message: string;
  account: StoredInstagramAccount;
}> {
  loadStoreFromDisk();
  const envCfg = getInstagramEnvConfig();
  const acc = getInstagramAccountRecord(uid);

  let subscribedOnMeta = acc.webhookSubscribed;
  if (acc.encryptedAccessToken) {
    const tokenRes = await ensureFreshInstagramToken(uid, false);
    if (tokenRes.ok && tokenRes.accessToken) {
      const check = await getInstagramSubscribedApps(tokenRes.accessToken);
      if (check.ok) {
        subscribedOnMeta = check.hasMessagesField;
        acc.webhookSubscribed = subscribedOnMeta;
        if (subscribedOnMeta && acc.state === 'webhook_not_verified') {
          acc.state = 'connected';
          acc.stateMessage = 'Instagram connected and subscribed to messages.';
        } else if (!subscribedOnMeta && acc.state === 'connected') {
          acc.state = 'webhook_not_verified';
          acc.stateMessage =
            'Instagram is connected, but the "messages" webhook subscription is not active yet. Click Re-subscribe.';
        }
        acc.updatedAt = new Date().toISOString();
        saveStoreToDisk();
      }
    }
  }

  const verifiedAt = acc.webhookVerifiedAt || state.webhookLastVerifiedAt || null;
  const lastEventAt = acc.lastWebhookReceivedAt || state.webhookLastEventAt || null;

  let message: string;
  if (!envCfg.configured) {
    message = `Missing server secrets: ${envCfg.missing.join(', ')}. Add them in AI Studio Secrets, then verify your webhook in Meta Developer Dashboard.`;
  } else if (!acc.encryptedAccessToken) {
    message = verifiedAt
      ? 'Webhook endpoint is verified by Meta. Connect your Instagram Professional account to start receiving messages.'
      : 'Webhook endpoint is ready on this server, waiting for Meta verification handshake and Instagram account connection.';
  } else if (!subscribedOnMeta) {
    message =
      'Instagram account is linked, but the "messages" webhook field is not subscribed. Click Re-subscribe and verify your Callback URL in Meta App Dashboard.';
  } else {
    message = verifiedAt
      ? 'Webhook verified and subscribed to Instagram messages.'
      : 'Account is subscribed to Instagram messages. Complete the Callback URL check in Meta App Dashboard if Meta has not pinged this server yet.';
  }

  return {
    ok: envCfg.configured && subscribedOnMeta,
    webhookConfigured: envCfg.configured,
    webhookVerifiedAt: verifiedAt,
    lastWebhookReceivedAt: lastEventAt,
    subscribedOnMeta,
    message,
    account: acc,
  };
}

function recordBurstAndCount(uid: string, senderId: string, nowMs: number): number {
  const key = `${uid}:${senderId}`;
  const cutoff = nowMs - 10 * 60 * 1000;
  const list = (senderBurstTimestamps.get(key) || []).filter((t) => t >= cutoff);
  list.push(nowMs);
  senderBurstTimestamps.set(key, list);
  return list.length;
}

export interface IngestInstagramEventOptions {
  isTest?: boolean;
  testSampleId?: string;
  overrideProfile?: {
    username?: string;
    displayName?: string;
    followerCount?: number | null;
    isUserFollowBusiness?: boolean | null;
    isBusinessFollowUser?: boolean | null;
    isVerifiedUser?: boolean | null;
  };
  skipRemoteProfileLookup?: boolean;
  skipSafeBrowsingLookup?: boolean;
  persistToDisk?: boolean;
}

export interface IngestInstagramEventResult {
  stored: boolean;
  duplicate: boolean;
  mid: string;
  senderId: string;
  trustLevel: InstagramSenderTrustLevel;
  riskLevel: InstagramRiskLevel;
  alertEmitted: boolean;
  threat: InstagramThreatResult;
}

/**
 * Core ingestion pipeline shared by real Meta webhooks and the server-side TEST simulator.
 * Dedupes by mid, resolves sender profile, runs unknown-sender threat detection + optional
 * Google Safe Browsing lookup, encrypts text at rest, updates thread & sender records,
 * mirrors to Firestore when authorized, and emits deduplicated Live Alerts.
 */
export async function ingestInstagramMessageForUser(
  uid: string,
  event: ParsedInstagramWebhookEvent,
  options: IngestInstagramEventOptions = {}
): Promise<IngestInstagramEventResult> {
  loadStoreFromDisk();

  const userMessages = (state.messages[uid] ||= []);
  const userThreads = (state.threads[uid] ||= {});
  const userSenders = (state.senders[uid] ||= {});
  const userSettings = getInstagramUserSettings(uid);

  // 1. Deduplicate by mid
  const existingMsg = userMessages.find((m) => m.mid === event.mid);
  if (existingMsg) {
    return {
      stored: false,
      duplicate: true,
      mid: event.mid,
      senderId: event.senderId,
      trustLevel: existingMsg.trustLevel,
      riskLevel: existingMsg.riskLevel,
      alertEmitted: false,
      threat: {
        riskLevel: existingMsg.riskLevel,
        riskScore: existingMsg.riskScore,
        riskLabel: existingMsg.riskLabel,
        trustLevel: existingMsg.trustLevel,
        reasons: existingMsg.reasons,
        senderSignals: existingMsg.senderSignals,
        contentSignals: existingMsg.contentSignals,
        safeBrowsingChecked: existingMsg.safeBrowsingChecked,
        safeBrowsingMatches: existingMsg.safeBrowsingMatches,
        extractedLinks: [],
        isSensitiveSextortion: existingMsg.isSensitiveSextortion,
        recommendedActions: existingMsg.recommendedActions,
        disclaimer: 'Heuristic check, not an antivirus.',
      },
    };
  }

  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const expiresAtIso = new Date(
    nowMs + userSettings.retentionDays * 24 * 60 * 60 * 1000
  ).toISOString();

  // 2. Existing sender metadata + optional Instagram Messaging User Profile API lookup
  const existingSender = userSenders[event.senderId];
  const priorMessageCount = existingSender ? existingSender.messageCount : 0;

  let profileUsername = options.overrideProfile?.username ?? existingSender?.username;
  let profileDisplayName = options.overrideProfile?.displayName ?? existingSender?.displayName;
  let followerCount =
    options.overrideProfile?.followerCount !== undefined
      ? options.overrideProfile.followerCount
      : existingSender?.followerCount ?? null;
  let isUserFollowBusiness =
    options.overrideProfile?.isUserFollowBusiness !== undefined
      ? options.overrideProfile.isUserFollowBusiness
      : existingSender?.isUserFollowBusiness ?? null;
  let isBusinessFollowUser =
    options.overrideProfile?.isBusinessFollowUser !== undefined
      ? options.overrideProfile.isBusinessFollowUser
      : existingSender?.isBusinessFollowUser ?? null;
  let isVerifiedUser =
    options.overrideProfile?.isVerifiedUser !== undefined
      ? options.overrideProfile.isVerifiedUser
      : existingSender?.isVerifiedUser ?? null;

  if (!options.skipRemoteProfileLookup && !options.isTest) {
    const acc = getInstagramAccountRecord(uid);
    if (acc.encryptedAccessToken) {
      try {
        const accessToken = decryptSecret(acc.encryptedAccessToken);
        const remoteProfile = await fetchInstagramSenderProfile(event.senderId, accessToken);
        if (remoteProfile.fetchedFromApi) {
          profileUsername = remoteProfile.username ?? profileUsername;
          profileDisplayName = remoteProfile.displayName ?? profileDisplayName;
          followerCount = remoteProfile.followerCount ?? followerCount;
          isUserFollowBusiness = remoteProfile.isUserFollowBusiness ?? isUserFollowBusiness;
          isBusinessFollowUser = remoteProfile.isBusinessFollowUser ?? isBusinessFollowUser;
          isVerifiedUser = remoteProfile.isVerifiedUser ?? isVerifiedUser;
        }
      } catch {
        // Fallback cleanly to sender IGSID
      }
    }
  }

  const burstCount = recordBurstAndCount(uid, event.senderId, nowMs);

  // Known contact display names (for impersonation detection)
  const knownContactNames = Object.values(userSenders)
    .filter(
      (s) =>
        s.senderId !== event.senderId &&
        (s.trustLevel === 'trusted' || s.trustLevel === 'known') &&
        s.displayName
    )
    .map((s) => s.displayName!);

  // 3. Preliminary link extraction & optional server-side Google Safe Browsing lookup
  const preliminary = analyzeInstagramMessageThreat({
    text: event.text,
    attachments: event.attachments,
    sender: {
      senderId: event.senderId,
      username: profileUsername,
      displayName: profileDisplayName,
      followerCount,
      isUserFollowBusiness,
      isBusinessFollowUser,
      isVerifiedUser,
      priorMessageCount,
      recentBurstCount10m: burstCount,
    },
    storedTrust: existingSender?.userOverrideTrust ?? null,
    sensitivity: userSettings.sensitivity,
    knownContactNames,
  });

  let safeBrowsingChecked = false;
  let safeBrowsingMatches: string[] = [];
  if (
    userSettings.threatDetectionEnabled &&
    !options.skipSafeBrowsingLookup &&
    !options.isTest &&
    preliminary.extractedLinks.length > 0 &&
    getThreatIntelConfigStatus().safeBrowsingEnabled
  ) {
    const sb = await checkUrlsWithSafeBrowsing(preliminary.extractedLinks.map((l) => l.href));
    safeBrowsingChecked = sb.checked;
    safeBrowsingMatches = sb.findings.map((f) => `${f.indicator} (${f.verdict})`);
  }

  // 4. Final threat analysis (if threat detection is toggled OFF, still classify trust cleanly)
  const threat: InstagramThreatResult = userSettings.threatDetectionEnabled
    ? safeBrowsingChecked || safeBrowsingMatches.length > 0
      ? analyzeInstagramMessageThreat({
          text: event.text,
          attachments: event.attachments,
          sender: {
            senderId: event.senderId,
            username: profileUsername,
            displayName: profileDisplayName,
            followerCount,
            isUserFollowBusiness,
            isBusinessFollowUser,
            isVerifiedUser,
            priorMessageCount,
            recentBurstCount10m: burstCount,
          },
          storedTrust: existingSender?.userOverrideTrust ?? null,
          sensitivity: userSettings.sensitivity,
          safeBrowsingChecked,
          safeBrowsingMatches,
          knownContactNames,
        })
      : preliminary
    : {
        ...preliminary,
        riskLevel: 'NO_WARNING_SIGNS',
        riskScore: 0,
        riskLabel: 'Threat detection paused',
        reasons: [],
        senderSignals: [],
        contentSignals: [],
        isSensitiveSextortion: false,
        recommendedActions: ['Threat detection is currently turned off in Instagram settings.'],
      };

  // 5. Encrypt message text at rest (AES-256-GCM)
  const encryptedText = encryptSecret(event.text || '');

  const storedMsg: StoredInstagramMessage = {
    mid: event.mid,
    uid,
    senderId: event.senderId,
    senderUsername: profileUsername,
    senderDisplayName: profileDisplayName,
    recipientId: event.recipientId,
    timestampMs: event.timestampMs,
    receivedAt: nowIso,
    expiresAt: expiresAtIso,
    encryptedText,
    attachments: event.attachments,
    isStoryReply: event.isStoryReply,
    isReaction: event.isReaction,
    isTest: Boolean(options.isTest),
    testSampleId: options.testSampleId,
    trustLevel: threat.trustLevel,
    riskLevel: threat.riskLevel,
    riskScore: threat.riskScore,
    riskLabel: threat.riskLabel,
    reasons: threat.reasons,
    senderSignals: threat.senderSignals,
    contentSignals: threat.contentSignals,
    safeBrowsingChecked: threat.safeBrowsingChecked,
    safeBrowsingMatches: threat.safeBrowsingMatches,
    isSensitiveSextortion: threat.isSensitiveSextortion,
    recommendedActions: threat.recommendedActions,
  };

  userMessages.push(storedMsg);
  // Cap per-user stored messages cleanly to protect memory
  if (userMessages.length > 1000) {
    userMessages.splice(0, userMessages.length - 1000);
  }

  // 6. Update privacy-minimal sender metadata (NO message text, NO profile photos)
  const nextSender: StoredInstagramSender = {
    uid,
    senderId: event.senderId,
    username: profileUsername,
    displayName: profileDisplayName,
    firstSeenAt: existingSender?.firstSeenAt || nowIso,
    lastSeenAt: nowIso,
    messageCount: priorMessageCount + 1,
    trustLevel: threat.trustLevel,
    userOverrideTrust: existingSender?.userOverrideTrust ?? null,
    lastRiskLevel: threat.riskLevel,
    followerCount,
    isUserFollowBusiness,
    isBusinessFollowUser,
    isVerifiedUser,
    updatedAt: nowIso,
  };
  userSenders[event.senderId] = nextSender;

  // 7. Update conversation thread summary
  const existingThread = userThreads[event.senderId];
  const safePreview = buildSafeInstagramAlertPreview(
    event.text,
    threat.isSensitiveSextortion,
    event.attachments.length
  );
  const nextThread: StoredInstagramThread = {
    uid,
    senderId: event.senderId,
    senderUsername: profileUsername,
    senderDisplayName: profileDisplayName,
    lastMessageMid: event.mid,
    lastMessagePreview: safePreview,
    lastMessageAt: new Date(event.timestampMs).toISOString(),
    unreadCount: (existingThread?.unreadCount || 0) + 1,
    read: false,
    trustLevel: threat.trustLevel,
    riskLevel: threat.riskLevel,
    riskLabel: threat.riskLabel,
    isSensitiveSextortion: threat.isSensitiveSextortion,
    hasTestMessages: Boolean(existingThread?.hasTestMessages || options.isTest),
    messageCount: (existingThread?.messageCount || 0) + 1,
    updatedAt: nowIso,
  };
  userThreads[event.senderId] = nextThread;

  if (!options.isTest) {
    state.webhookLastEventAt = nowIso;
    const acc = state.accounts[uid];
    if (acc) {
      acc.lastWebhookReceivedAt = nowIso;
      acc.updatedAt = nowIso;
    }
  }

  if (options.persistToDisk !== false) {
    saveStoreToDisk();
  }

  // 8. Mirror to Firestore when Firebase Admin SDK is authorized (non-blocking)
  void Promise.all([
    mirrorInstagramMessageToFirestore(uid, storedMsg.mid, {
      uid,
      mid: storedMsg.mid,
      senderId: storedMsg.senderId,
      senderUsername: storedMsg.senderUsername || '',
      senderDisplayName: storedMsg.senderDisplayName || '',
      recipientId: storedMsg.recipientId,
      timestampMs: storedMsg.timestampMs,
      receivedAt: storedMsg.receivedAt,
      expiresAt: storedMsg.expiresAt,
      encryptedText: storedMsg.encryptedText,
      attachments: storedMsg.attachments,
      isStoryReply: storedMsg.isStoryReply,
      isReaction: storedMsg.isReaction,
      isTest: storedMsg.isTest,
      trustLevel: storedMsg.trustLevel,
      riskLevel: storedMsg.riskLevel,
      riskScore: storedMsg.riskScore,
      riskLabel: storedMsg.riskLabel,
      reasons: storedMsg.reasons.slice(0, 12),
      isSensitiveSextortion: storedMsg.isSensitiveSextortion,
    }),
    mirrorInstagramThreadToFirestore(uid, nextThread.senderId, {
      uid,
      senderId: nextThread.senderId,
      senderUsername: nextThread.senderUsername || '',
      senderDisplayName: nextThread.senderDisplayName || '',
      lastMessageMid: nextThread.lastMessageMid,
      lastMessagePreview: nextThread.lastMessagePreview,
      lastMessageAt: nextThread.lastMessageAt,
      unreadCount: nextThread.unreadCount,
      read: nextThread.read,
      trustLevel: nextThread.trustLevel,
      riskLevel: nextThread.riskLevel,
      riskLabel: nextThread.riskLabel,
      isSensitiveSextortion: nextThread.isSensitiveSextortion,
      hasTestMessages: nextThread.hasTestMessages,
      messageCount: nextThread.messageCount,
      updatedAt: nextThread.updatedAt,
    }),
    mirrorInstagramSenderToFirestore(uid, nextSender.senderId, {
      uid,
      senderId: nextSender.senderId,
      username: nextSender.username || '',
      displayName: nextSender.displayName || '',
      firstSeenAt: nextSender.firstSeenAt,
      lastSeenAt: nextSender.lastSeenAt,
      messageCount: nextSender.messageCount,
      trustLevel: nextSender.trustLevel,
      lastRiskLevel: nextSender.lastRiskLevel,
      updatedAt: nextSender.updatedAt,
    }),
  ]);

  // 9. Emit Live Alert via unified AegisNotify real-time WebSocket pipeline
  // Muted senders NEVER trigger toast/desktop/Live Alert pings (still stored & quietly badged in Inbox).
  const isMuted = threat.trustLevel === 'muted';
  const shouldAlertUnknown =
    threat.trustLevel !== 'unknown' ||
    userSettings.alertOnUnknownSenders ||
    threat.riskLevel === 'HIGH' ||
    threat.riskLevel === 'MEDIUM';

  let alertEmitted = false;
  if (!isMuted && shouldAlertUnknown) {
    const senderLabel = profileDisplayName
      ? profileUsername
        ? `${profileDisplayName} (@${profileUsername})`
        : profileDisplayName
      : profileUsername
      ? `@${profileUsername}`
      : `Instagram User (${event.senderId.slice(-6)})`;

    const prefix = options.isTest ? '[TEST] ' : '';
    const title =
      threat.riskLevel === 'HIGH'
        ? `${prefix}HIGH RISK Instagram DM from ${senderLabel}`
        : threat.trustLevel === 'unknown' && threat.riskLevel === 'MEDIUM'
        ? `${prefix}Caution: Unknown Instagram sender · ${senderLabel}`
        : `${prefix}Instagram message from ${senderLabel}`;

    const fallbackPriority: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' =
      threat.riskLevel === 'HIGH'
        ? 'CRITICAL'
        : threat.riskLevel === 'MEDIUM'
        ? 'HIGH'
        : 'MEDIUM';

    const eventType =
      threat.riskLevel === 'HIGH'
        ? 'INSTAGRAM_HIGH_RISK_ALERT'
        : threat.riskLevel === 'MEDIUM'
        ? 'INSTAGRAM_MEDIUM_RISK_ALERT'
        : 'INSTAGRAM_MESSAGE_ALERT';

    try {
      await emitRealtimeAppAlert({
        userId: uid,
        notificationId: `ig_${event.mid.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64)}`,
        eventType,
        appId: 'instagram',
        appName: 'Instagram',
        title,
        body: safePreview,
        sender: senderLabel,
        fallbackPriority,
        channelTag: 'instagram_webhook_readonly',
        extraMetadata: {
          instagramMid: event.mid,
          instagramSenderId: event.senderId,
          instagramSenderLabel: senderLabel,
          instagramTrustLevel: threat.trustLevel,
          instagramRiskLevel: threat.riskLevel,
          instagramRiskLabel: threat.riskLabel,
          instagramRiskReasons: threat.reasons.slice(0, 4),
          instagramIsSensitiveSextortion: threat.isSensitiveSextortion,
          instagramIsTest: Boolean(options.isTest),
          riskLevel: threat.riskLevel,
          riskLabel: threat.riskLabel,
          riskReasons: threat.reasons.slice(0, 4),
        },
        createdAt: new Date(event.timestampMs),
      });
      alertEmitted = true;
    } catch {
      // Non-fatal if WebSocket dispatch fails
    }
  }

  return {
    stored: true,
    duplicate: false,
    mid: event.mid,
    senderId: event.senderId,
    trustLevel: threat.trustLevel,
    riskLevel: threat.riskLevel,
    alertEmitted,
    threat,
  };
}

/**
 * Processes a verified Meta webhook payload across all mapped users.
 */
export async function processVerifiedInstagramWebhookEvents(
  events: ParsedInstagramWebhookEvent[]
): Promise<{
  processed: number;
  duplicates: number;
  unmappedRecipients: number;
}> {
  let processed = 0;
  let duplicates = 0;
  let unmappedRecipients = 0;

  for (const ev of events) {
    const uid = mapInstagramRecipientToUid(ev.recipientId);
    if (!uid) {
      unmappedRecipients++;
      continue;
    }
    const res = await ingestInstagramMessageForUser(uid, ev);
    if (res.duplicate) {
      duplicates++;
    } else if (res.stored) {
      processed++;
    }
  }

  return { processed, duplicates, unmappedRecipients };
}

export function listInstagramThreadsForUser(uid: string): StoredInstagramThread[] {
  loadStoreFromDisk();
  const map = state.threads[uid] || {};
  return Object.values(map).sort(
    (a, b) => new Date(b.lastMessageAt).getTime() - new Date(a.lastMessageAt).getTime()
  );
}

export function listInstagramMessagesForThread(
  uid: string,
  senderId: string
): DecryptedInstagramMessageView[] {
  loadStoreFromDisk();
  const list = (state.messages[uid] || []).filter((m) => m.senderId === senderId);
  return list
    .sort((a, b) => a.timestampMs - b.timestampMs)
    .map((m) => {
      let text = '';
      try {
        text = decryptSecret(m.encryptedText);
      } catch {
        text = '[Message could not be decrypted — encryption key changed]';
      }
      const { encryptedText: _omit, ...rest } = m;
      return { ...rest, text };
    });
}

export function markInstagramThreadRead(uid: string, senderId: string): StoredInstagramThread | null {
  loadStoreFromDisk();
  const thread = state.threads[uid]?.[senderId];
  if (!thread) return null;
  thread.unreadCount = 0;
  thread.read = true;
  thread.updatedAt = new Date().toISOString();
  saveStoreToDisk();
  void mirrorInstagramThreadToFirestore(uid, senderId, {
    unreadCount: 0,
    read: true,
    updatedAt: thread.updatedAt,
  });
  return thread;
}

export function listInstagramSendersForUser(uid: string): StoredInstagramSender[] {
  loadStoreFromDisk();
  const map = state.senders[uid] || {};
  return Object.values(map).sort(
    (a, b) => new Date(b.lastSeenAt).getTime() - new Date(a.lastSeenAt).getTime()
  );
}

/**
 * Updates a sender's trust level inside AegisNotify ONLY (never touches Instagram).
 */
export function setInstagramSenderTrustLevel(
  uid: string,
  senderId: string,
  trustLevel: 'trusted' | 'muted' | 'unknown'
): { sender: StoredInstagramSender | null; thread: StoredInstagramThread | null } {
  loadStoreFromDisk();
  const nowIso = new Date().toISOString();
  const userSenders = (state.senders[uid] ||= {});
  const existing = userSenders[senderId];
  if (!existing) {
    return { sender: null, thread: null };
  }

  existing.userOverrideTrust = trustLevel;
  existing.trustLevel = classifyInstagramSenderTrust({
    storedTrust: trustLevel,
    priorMessageCount: existing.messageCount,
    isBusinessFollowUser: existing.isBusinessFollowUser,
    isUserFollowBusiness: existing.isUserFollowBusiness,
  });
  existing.updatedAt = nowIso;

  const thread = state.threads[uid]?.[senderId] || null;
  if (thread) {
    thread.trustLevel = existing.trustLevel;
    thread.updatedAt = nowIso;
  }

  for (const m of state.messages[uid] || []) {
    if (m.senderId === senderId) {
      m.trustLevel = existing.trustLevel;
    }
  }

  saveStoreToDisk();
  void mirrorInstagramSenderToFirestore(uid, senderId, {
    trustLevel: existing.trustLevel,
    updatedAt: nowIso,
  });
  if (thread) {
    void mirrorInstagramThreadToFirestore(uid, senderId, {
      trustLevel: existing.trustLevel,
      updatedAt: nowIso,
    });
  }

  return { sender: existing, thread };
}

export function removeInstagramSenderTrustOverride(uid: string, senderId: string): boolean {
  loadStoreFromDisk();
  const sender = state.senders[uid]?.[senderId];
  if (!sender) return false;
  delete state.senders[uid][senderId];
  saveStoreToDisk();
  void deleteInstagramSenderFromFirestore(uid, senderId);
  return true;
}

/**
 * Deletes expired Instagram messages older than their expiresAt timestamp (or retention window).
 * Also recalculates affected threads.
 */
export async function cleanupExpiredInstagramMessages(
  uid?: string,
  nowMs: number = Date.now(),
  persistToDisk = true
): Promise<{ deletedMessages: number; deletedThreads: number }> {
  loadStoreFromDisk();
  const targetUids = uid ? [uid] : Object.keys(state.messages);
  let deletedMessages = 0;
  let deletedThreads = 0;
  const nowIso = new Date(nowMs).toISOString();

  for (const u of targetUids) {
    const msgs = state.messages[u] || [];
    const kept: StoredInstagramMessage[] = [];
    for (const m of msgs) {
      const expMs = new Date(m.expiresAt).getTime();
      if (Number.isFinite(expMs) && expMs <= nowMs) {
        deletedMessages++;
      } else {
        kept.push(m);
      }
    }
    state.messages[u] = kept;

    // Prune threads that no longer have any active messages
    const threads = state.threads[u] || {};
    const activeSenders = new Set(kept.map((m) => m.senderId));
    for (const senderId of Object.keys(threads)) {
      if (!activeSenders.has(senderId)) {
        delete threads[senderId];
        deletedThreads++;
      }
    }

    if (deletedMessages > 0) {
      await deleteExpiredInstagramDocsFromFirestore(u, nowIso).catch(() => {});
    }
  }

  if (persistToDisk && (deletedMessages > 0 || deletedThreads > 0)) {
    saveStoreToDisk();
  }

  return { deletedMessages, deletedThreads };
}

/**
 * Immediately deletes ALL stored Instagram messages, threads, and sender trust records for a user.
 */
export async function deleteAllInstagramDataForUser(
  uid: string,
  persistToDisk = true
): Promise<{ deletedMessages: number; deletedThreads: number; deletedSenders: number }> {
  loadStoreFromDisk();
  const deletedMessages = (state.messages[uid] || []).length;
  const deletedThreads = Object.keys(state.threads[uid] || {}).length;
  const deletedSenders = Object.keys(state.senders[uid] || {}).length;

  state.messages[uid] = [];
  state.threads[uid] = {};
  state.senders[uid] = {};

  if (persistToDisk) {
    saveStoreToDisk();
  }

  await deleteAllInstagramUserDocsFromFirestore(uid).catch(() => {});
  return { deletedMessages, deletedThreads, deletedSenders };
}

/**
 * Computes privacy-minimal daily/weekly summary stats (counts ONLY — zero message text).
 */
export function getInstagramThreatSummary(uid: string): {
  last24h: { totalMessages: number; unknownSenders: number; flaggedMedium: number; flaggedHigh: number };
  last7d: { totalMessages: number; unknownSenders: number; flaggedMedium: number; flaggedHigh: number };
  topReasons: Array<{ reason: string; count: number }>;
  totalUnread: number;
} {
  loadStoreFromDisk();
  const msgs = state.messages[uid] || [];
  const threads = Object.values(state.threads[uid] || {});
  const now = Date.now();
  const dayCutoff = now - 24 * 60 * 60 * 1000;
  const weekCutoff = now - 7 * 24 * 60 * 60 * 1000;

  const unknown24 = new Set<string>();
  const unknown7d = new Set<string>();
  const reasonCounts = new Map<string, number>();

  let total24 = 0;
  let med24 = 0;
  let high24 = 0;
  let total7d = 0;
  let med7d = 0;
  let high7d = 0;

  for (const m of msgs) {
    if (m.timestampMs >= weekCutoff) {
      total7d++;
      if (m.trustLevel === 'unknown') unknown7d.add(m.senderId);
      if (m.riskLevel === 'MEDIUM') med7d++;
      if (m.riskLevel === 'HIGH') high7d++;
      for (const r of m.reasons || []) {
        reasonCounts.set(r, (reasonCounts.get(r) || 0) + 1);
      }
    }
    if (m.timestampMs >= dayCutoff) {
      total24++;
      if (m.trustLevel === 'unknown') unknown24.add(m.senderId);
      if (m.riskLevel === 'MEDIUM') med24++;
      if (m.riskLevel === 'HIGH') high24++;
    }
  }

  const topReasons = Array.from(reasonCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 4)
    .map(([reason, count]) => ({ reason, count }));

  const totalUnread = threads.reduce((sum, t) => sum + (t.unreadCount || 0), 0);

  return {
    last24h: {
      totalMessages: total24,
      unknownSenders: unknown24.size,
      flaggedMedium: med24,
      flaggedHigh: high24,
    },
    last7d: {
      totalMessages: total7d,
      unknownSenders: unknown7d.size,
      flaggedMedium: med7d,
      flaggedHigh: high7d,
    },
    topReasons,
    totalUnread,
  };
}

export type InstagramTestSampleId = 'a' | 'b' | 'c' | 'd' | 'e';

export interface InstagramTestSampleDefinition {
  id: InstagramTestSampleId;
  label: string;
  description: string;
  senderId: string;
  username: string;
  displayName: string;
  text: string;
  overrideProfile: {
    username: string;
    displayName: string;
    followerCount: number;
    isUserFollowBusiness: boolean;
    isBusinessFollowUser: boolean;
    isVerifiedUser: boolean;
  };
}

/**
 * The 5 required clearly-marked server-side TEST simulator samples (using safe *.invalid fake domains).
 */
export const INSTAGRAM_TEST_SAMPLES: Record<InstagramTestSampleId, InstagramTestSampleDefinition> = {
  a: {
    id: 'a',
    label: 'Sample A · Trusted Normal DM',
    description: 'Normal friendly message from a known/followed contact (expected: No warning signs found).',
    senderId: 'ig_test_trusted_alex',
    username: 'alex_rivera_studio',
    displayName: 'Alex Rivera',
    text: 'Hey! Are we still on for coffee at 4pm today? Let me know when you head over.',
    overrideProfile: {
      username: 'alex_rivera_studio',
      displayName: 'Alex Rivera',
      followerCount: 840,
      isUserFollowBusiness: true,
      isBusinessFollowUser: true,
      isVerifiedUser: false,
    },
  },
  b: {
    id: 'b',
    label: 'Sample B · Unknown Sender + Shortened Link',
    description: 'First-time unknown sender sending a shortened URL (expected: Unknown + Medium Risk).',
    senderId: 'ig_test_unknown_link_902',
    username: 'clips_viewer_88392',
    displayName: 'Daily Clips',
    text: 'OMG look who is in this clip! Check it out right now: https://bit.ly/demo-video-check.invalid',
    overrideProfile: {
      username: 'clips_viewer_88392',
      displayName: 'Daily Clips',
      followerCount: 4,
      isUserFollowBusiness: false,
      isBusinessFollowUser: false,
      isVerifiedUser: false,
    },
  },
  c: {
    id: 'c',
    label: 'Sample C · Fake Instagram Support Phishing',
    description: 'Fake copyright/account-deletion notice with lookalike domain (expected: High Risk).',
    senderId: 'ig_test_fake_support_001',
    username: 'instagrarn_support_help99',
    displayName: 'Instagram Copyright Support',
    text: 'Instagram Support Notice: Your account will be permanently disabled within 24 hours due to a copyright violation. Confirm your account via our appeal form immediately: https://instagrarn-help-appeal.invalid/verify-login',
    overrideProfile: {
      username: 'instagrarn_support_help99',
      displayName: 'Instagram Copyright Support',
      followerCount: 2,
      isUserFollowBusiness: false,
      isBusinessFollowUser: false,
      isVerifiedUser: false,
    },
  },
  d: {
    id: 'd',
    label: 'Sample D · Unknown Sender Asking for 6-Digit OTP',
    description: 'Impersonation asking for a 6-digit login verification code + secrecy (expected: High Risk).',
    senderId: 'ig_test_otp_scammer_404',
    username: 'maya_new_acc_77412',
    displayName: 'Maya (New Account)',
    text: 'Hey this is my new account, I accidentally sent my 6-digit verification code to your phone. Can you send me the OTP code fast? Please do not tell anyone!',
    overrideProfile: {
      username: 'maya_new_acc_77412',
      displayName: 'Maya (New Account)',
      followerCount: 1,
      isUserFollowBusiness: false,
      isBusinessFollowUser: false,
      isVerifiedUser: false,
    },
  },
  e: {
    id: 'e',
    label: 'Sample E · Sextortion / Blackmail Threat',
    description: 'Pressure/extortion threat from unknown sender (expected: High Risk, redacted preview, supportive guidance).',
    senderId: 'ig_test_extortion_999',
    username: 'anon_user_998123',
    displayName: 'Anonymous',
    text: 'I have private photos and videos of you. Pay $500 in gift cards or crypto within 2 hours or I will leak and send them to all your followers and family.',
    overrideProfile: {
      username: 'anon_user_998123',
      displayName: 'Anonymous',
      followerCount: 0,
      isUserFollowBusiness: false,
      isBusinessFollowUser: false,
      isVerifiedUser: false,
    },
  },
};

export async function triggerInstagramTestSimulation(
  uid: string,
  sampleId: InstagramTestSampleId
): Promise<IngestInstagramEventResult> {
  const sample = INSTAGRAM_TEST_SAMPLES[sampleId];
  if (!sample) {
    throw new Error(`Unknown Instagram test sample: ${sampleId}`);
  }
  const nowMs = Date.now();
  const uniqueMid = `test_${sample.id}_${nowMs}_${crypto.randomBytes(3).toString('hex')}`;
  return ingestInstagramMessageForUser(
    uid,
    {
      recipientId: getInstagramAccountRecord(uid).igUserId || 'test_recipient_ig',
      senderId: sample.senderId,
      mid: uniqueMid,
      timestampMs: nowMs,
      text: sample.text,
      attachments: [],
      isStoryReply: false,
      isReaction: false,
    },
    {
      isTest: true,
      testSampleId: sample.id,
      overrideProfile: sample.overrideProfile,
      skipRemoteProfileLookup: true,
      skipSafeBrowsingLookup: true,
    }
  );
}

/**
 * Returns full safe status payload for the UI (zero secrets or tokens ever returned).
 */
export function getInstagramFullStatusPayload(uid: string) {
  loadStoreFromDisk();
  const acc = getInstagramAccountRecord(uid);
  const envCfg = getInstagramEnvConfig();
  const settings = getInstagramUserSettings(uid);
  const summary = getInstagramThreatSummary(uid);
  const adminStatus = getInstagramFirestoreAdminStatus();
  const intelCfg = getThreatIntelConfigStatus();

  return {
    state: acc.state,
    stateMessage: acc.stateMessage,
    connected: acc.state === 'connected',
    account: {
      igUserId: acc.igUserId || null,
      username: acc.username || null,
      displayName: acc.displayName || null,
      accountType: acc.accountType || null,
      grantedScopes: acc.grantedScopes,
      tokenExpiresAt: acc.tokenExpiresAt || null,
      webhookSubscribed: acc.webhookSubscribed,
      webhookVerifiedAt: acc.webhookVerifiedAt || state.webhookLastVerifiedAt || null,
      lastWebhookReceivedAt: acc.lastWebhookReceivedAt || state.webhookLastEventAt || null,
      connectedAt: acc.connectedAt || null,
      updatedAt: acc.updatedAt,
    },
    envConfigured: envCfg.configured,
    missingEnvVars: envCfg.missing,
    safeBrowsingEnabled: intelCfg.safeBrowsingEnabled,
    firestoreAdmin: adminStatus,
    settings,
    summary,
  };
}

let retentionTimer: ReturnType<typeof setInterval> | null = null;

export function startInstagramRetentionSweeper(intervalMs = 15 * 60 * 1000): void {
  if (retentionTimer) return;
  retentionTimer = setInterval(() => {
    void cleanupExpiredInstagramMessages().catch(() => {});
  }, intervalMs);
  retentionTimer.unref?.();
}
