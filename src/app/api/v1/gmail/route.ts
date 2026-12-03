import { z } from 'zod';
import { authenticateUserRequest } from '../../../../lib/auth/requestAuth.js';
import { enforceRateLimit } from '../../../../lib/queue/worker.js';
import {
  normalizeGmailMessage,
  filterNewGmailMessagesForSync,
  type NormalizedGmailMessage,
} from '../../../../lib/integrations/realtimeHelpers.js';
import { emitRealtimeAppAlert } from '../../../../lib/integrations/realtimeIngestHelper.js';
import {
  classifyGmailApiError,
  fetchGmailJsonWithBackoff,
  listStoredServerGmailUsers,
  resolveServerGmailAccessToken,
} from '../../../../lib/integrations/gmailOAuthService.js';
import {
  analyzeEmailRisk,
  type EmailRiskReport,
} from '../../../../lib/integrations/emailThreatAnalyzer.js';

const SAFE_GMAIL_ID_RE = /^[a-zA-Z0-9_-]{4,128}$/;
const SAFE_PAGE_TOKEN_RE = /^[a-zA-Z0-9_=-]{1,256}$/;
const SAFE_HISTORY_ID_RE = /^[0-9]{1,32}$/;

const METADATA_HEADERS_QUERY =
  'format=metadata&metadataHeaders=Subject&metadataHeaders=From&metadataHeaders=To&metadataHeaders=Date&metadataHeaders=Reply-To&metadataHeaders=Return-Path&metadataHeaders=Authentication-Results&metadataHeaders=Received-SPF';

export interface RiskScoredGmailMessage extends NormalizedGmailMessage {
  risk: EmailRiskReport;
}

declare global {
  var __aegisSyncedGmailIds: Map<string, Set<string>> | undefined;
  var __aegisServerGmailHistoryIds: Map<string, string> | undefined;
  var __aegisServerGmailPollerStarted: boolean | undefined;
}

function getSyncedGmailIds(userId: string): Set<string> {
  if (!global.__aegisSyncedGmailIds) {
    global.__aegisSyncedGmailIds = new Map<string, Set<string>>();
  }
  let set = global.__aegisSyncedGmailIds.get(userId);
  if (!set) {
    set = new Set<string>();
    global.__aegisSyncedGmailIds.set(userId, set);
  }
  return set;
}

function getServerHistoryMap(): Map<string, string> {
  if (!global.__aegisServerGmailHistoryIds) {
    global.__aegisServerGmailHistoryIds = new Map<string, string>();
  }
  return global.__aegisServerGmailHistoryIds;
}

function extractHeaderGoogleToken(request: Request): string | null {
  const token = (request.headers.get('x-google-access-token') || '').trim();
  if (!token || token.length < 16 || /[\r\n]/.test(token)) {
    return null;
  }
  return token;
}

async function resolveActiveGmailToken(
  userId: string,
  request: Request
): Promise<{ accessToken: string; tokenSource: 'server_pkce' | 'browser_session' } | null> {
  const headerTok = extractHeaderGoogleToken(request);
  if (headerTok) {
    return { accessToken: headerTok, tokenSource: 'browser_session' };
  }
  const serverTok = await resolveServerGmailAccessToken(userId);
  if (serverTok?.accessToken) {
    return { accessToken: serverTok.accessToken, tokenSource: 'server_pkce' };
  }
  return null;
}

function getRawHeader(raw: any, name: string): string {
  const headers: Array<{ name?: string; value?: string }> = Array.isArray(raw?.payload?.headers)
    ? raw.payload.headers
    : [];
  const target = name.toLowerCase();
  const found = headers.find((h) => String(h?.name || '').toLowerCase() === target);
  return String(found?.value || '').trim();
}

function scoreNormalizedMessageFromRaw(raw: any): RiskScoredGmailMessage {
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

async function hydrateMessageIdsMetadata(
  googleToken: string,
  ids: string[],
  limit: number
): Promise<RiskScoredGmailMessage[]> {
  const cleanIds = Array.from(new Set(ids.filter((id) => SAFE_GMAIL_ID_RE.test(id)))).slice(
    0,
    limit
  );
  const hydrated = await Promise.all(
    cleanIds.map(async (id) => {
      const detail = await fetchGmailJsonWithBackoff(
        googleToken,
        `/messages/${encodeURIComponent(id)}?${METADATA_HEADERS_QUERY}`
      );
      if (!detail.ok || !detail.data) return null;
      return scoreNormalizedMessageFromRaw(detail.data);
    })
  );
  return hydrated
    .filter((m): m is RiskScoredGmailMessage => Boolean(m))
    .sort((a, b) => b.internalDateMs - a.internalDateMs);
}

/**
 * Privacy-first Gmail fetch: reads ONLY message metadata (From, Reply-To, Return-Path,
 * Authentication-Results, Subject, Date, Labels) and short Gmail snippets.
 * Full raw email bodies are NEVER stored on the server.
 */
async function fetchHydratedGmailMetadata(
  googleToken: string,
  opts: { q?: string; filter?: string; maxResults?: number; pageToken?: string }
): Promise<{
  messages: RiskScoredGmailMessage[];
  nextPageToken: string | null;
  historyId: string | null;
  emailAddress: string | null;
  unreadTotal: number;
}> {
  const maxResults = Math.min(Math.max(opts.maxResults || 15, 1), 25);
  const queryParts: string[] = [];
  if (opts.filter === 'unread') queryParts.push('is:unread');
  else if (opts.filter === 'starred') queryParts.push('is:starred');
  else if (opts.filter === 'important') queryParts.push('is:important');
  else queryParts.push('in:inbox');

  if (opts.q && opts.q.trim()) {
    queryParts.push(opts.q.trim().slice(0, 120));
  }

  const params = new URLSearchParams({
    maxResults: String(maxResults),
    q: queryParts.join(' '),
  });
  if (opts.pageToken && SAFE_PAGE_TOKEN_RE.test(opts.pageToken)) {
    params.set('pageToken', opts.pageToken);
  }

  const [profileRes, listRes] = await Promise.all([
    fetchGmailJsonWithBackoff(googleToken, '/profile'),
    fetchGmailJsonWithBackoff(googleToken, `/messages?${params.toString()}`),
  ]);

  if (!listRes.ok) {
    const diag = classifyGmailApiError(listRes.status, listRes.data);
    throw Object.assign(new Error(diag.userMessage), {
      httpStatus: diag.httpStatus,
      diagnosis: diag.diagnosis,
      googleReason: diag.googleReason,
      googleStatus: diag.googleStatus,
      consoleAction: diag.consoleAction,
    });
  }

  const rawIds: Array<{ id: string }> = Array.isArray(listRes.data?.messages)
    ? listRes.data.messages
    : [];

  const messages = await hydrateMessageIdsMetadata(
    googleToken,
    rawIds.map((r) => r.id),
    maxResults
  );
  const unreadTotal = messages.filter((m) => m.isUnread).length;
  const emailAddress =
    profileRes.ok && profileRes.data?.emailAddress ? String(profileRes.data.emailAddress) : null;
  const historyId =
    profileRes.ok && profileRes.data?.historyId ? String(profileRes.data.historyId) : null;
  const nextPageToken =
    typeof listRes.data?.nextPageToken === 'string' ? listRes.data.nextPageToken : null;

  return { messages, nextPageToken, historyId, emailAddress, unreadTotal };
}

/**
 * Incremental poll using `users.history.list` when `sinceHistoryId` is provided,
 * automatically falling back to `messages.list?q=in:inbox is:unread newer_than:1d`.
 */
async function pollGmailForNewMessages(
  googleToken: string,
  opts: { sinceHistoryId?: string; onlyUnread?: boolean; maxBatch?: number }
): Promise<{
  messages: RiskScoredGmailMessage[];
  historyId: string | null;
  emailAddress: string | null;
  unreadTotal: number;
  usedHistoryApi: boolean;
}> {
  const maxBatch = Math.min(Math.max(opts.maxBatch || 8, 1), 15);
  const profileRes = await fetchGmailJsonWithBackoff(googleToken, '/profile');
  if (!profileRes.ok) {
    const diag = classifyGmailApiError(profileRes.status, profileRes.data);
    throw Object.assign(new Error(diag.userMessage), {
      httpStatus: diag.httpStatus,
      diagnosis: diag.diagnosis,
      googleReason: diag.googleReason,
      googleStatus: diag.googleStatus,
      consoleAction: diag.consoleAction,
    });
  }

  const emailAddress = profileRes.data?.emailAddress ? String(profileRes.data.emailAddress) : null;
  let latestHistoryId = profileRes.data?.historyId ? String(profileRes.data.historyId) : null;

  // Attempt lightweight history.list when we have a valid cursor
  if (opts.sinceHistoryId && SAFE_HISTORY_ID_RE.test(opts.sinceHistoryId)) {
    const histRes = await fetchGmailJsonWithBackoff(
      googleToken,
      `/history?startHistoryId=${encodeURIComponent(opts.sinceHistoryId)}&historyTypes=messageAdded&maxResults=20`
    );
    if (histRes.ok) {
      if (histRes.data?.historyId) {
        latestHistoryId = String(histRes.data.historyId);
      }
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
      const messages = await hydrateMessageIdsMetadata(googleToken, addedIds, maxBatch);
      return {
        messages,
        historyId: latestHistoryId,
        emailAddress,
        unreadTotal: messages.filter((m) => m.isUnread).length,
        usedHistoryApi: true,
      };
    }
    // 404 historyId too old -> fall through cleanly to messages.list
    if (histRes.status !== 404) {
      const diag = classifyGmailApiError(histRes.status, histRes.data);
      throw Object.assign(new Error(diag.userMessage), {
        httpStatus: diag.httpStatus,
        diagnosis: diag.diagnosis,
        googleReason: diag.googleReason,
        googleStatus: diag.googleStatus,
        consoleAction: diag.consoleAction,
      });
    }
  }

  // Fallback query: recent unread inbox messages from the last day
  const q = opts.onlyUnread !== false ? 'in:inbox is:unread newer_than:1d' : 'in:inbox newer_than:1d';
  const listRes = await fetchGmailJsonWithBackoff(
    googleToken,
    `/messages?maxResults=${Math.max(maxBatch, 10)}&q=${encodeURIComponent(q)}`
  );
  if (!listRes.ok) {
    const diag = classifyGmailApiError(listRes.status, listRes.data);
    throw Object.assign(new Error(diag.userMessage), {
      httpStatus: diag.httpStatus,
      diagnosis: diag.diagnosis,
      googleReason: diag.googleReason,
      googleStatus: diag.googleStatus,
      consoleAction: diag.consoleAction,
    });
  }

  const rawIds: Array<{ id: string }> = Array.isArray(listRes.data?.messages)
    ? listRes.data.messages
    : [];
  const messages = await hydrateMessageIdsMetadata(
    googleToken,
    rawIds.map((r) => r.id),
    Math.max(maxBatch, 10)
  );
  return {
    messages,
    historyId: latestHistoryId,
    emailAddress,
    unreadTotal: messages.filter((m) => m.isUnread).length,
    usedHistoryApi: false,
  };
}

async function ingestGmailAlertInMemory(userId: string, msg: RiskScoredGmailMessage) {
  const notificationId = `gmail_${msg.id}_${Date.now().toString(36)}`;
  const isHighRisk = msg.risk.riskLevel === 'HIGH';
  const title = isHighRisk
    ? `HIGH RISK Email · ${msg.subject}`
    : `Gmail · ${msg.subject}`;
  const riskReasons = msg.risk.reasons.slice(0, 4).map((r) => r.title);
  const snippetBody = msg.snippet.slice(0, 240) || msg.subject;
  const body =
    isHighRisk && riskReasons.length > 0
      ? `Warning (${msg.risk.riskLabel}): ${riskReasons.join('; ')} — ${snippetBody}`
      : snippetBody;

  const result = await emitRealtimeAppAlert({
    userId,
    notificationId,
    eventType: isHighRisk ? 'GMAIL_HIGH_RISK_ALERT' : 'GMAIL_INBOX_SYNC',
    appId: 'gmail',
    appName: 'Gmail',
    title,
    // Only the short notification snippet and risk metadata are emitted; raw email bodies are NEVER stored
    body,
    sender: msg.from,
    fallbackPriority: isHighRisk ? 'CRITICAL' : msg.priority,
    channelTag: 'GMAIL_SYNC_READONLY',
    extraMetadata: {
      gmailMessageId: msg.id,
      gmailThreadId: msg.threadId,
      from: msg.from,
      subject: msg.subject,
      readOnlyMetadataSync: true,
      riskLevel: msg.risk.riskLevel,
      riskLabel: msg.risk.riskLabel,
      riskScore: msg.risk.score,
      riskReasons,
      riskDisclaimer: msg.risk.disclaimer,
    },
    createdAt: new Date(msg.internalDateMs || Date.now()),
  });
  return result.notificationId;
}

const GmailActionSchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('sync'),
    onlyUnread: z.boolean().optional().default(true),
    maxBatch: z.number().int().min(1).max(15).optional().default(8),
  }),
  z.object({
    action: z.literal('poll'),
    sinceHistoryId: z.string().max(32).optional(),
    onlyUnread: z.boolean().optional().default(true),
    maxBatch: z.number().int().min(1).max(15).optional().default(8),
  }),
]);

export async function GET(request: Request) {
  const auth = authenticateUserRequest(request);
  if (!auth.ok || !auth.user) {
    return auth.response!;
  }

  const rate = await enforceRateLimit(`gmail_read:${auth.user.userId}`, 40, 60);
  if (!rate.allowed) {
    return Response.json(
      {
        success: false,
        diagnosis: 'rate_limited',
        googleReason: 'gateway_rate_limit',
        message: 'Too many Gmail inbox requests. Please wait a minute.',
      },
      { status: 429 }
    );
  }

  let resolved: { accessToken: string; tokenSource: 'server_pkce' | 'browser_session' } | null = null;
  try {
    resolved = await resolveActiveGmailToken(auth.user.userId, request);
  } catch (err: any) {
    return Response.json(
      {
        success: false,
        needsGmailAuth: true,
        errorCode: 'TOKEN_EXPIRED',
        diagnosis: 'token_expired',
        httpStatus: err?.httpStatus || 401,
        googleReason: err?.googleReason || 'invalid_grant',
        message: err?.message || 'Session expired — click Reconnect Gmail to continue.',
      },
      { status: 401 }
    );
  }

  if (!resolved) {
    return Response.json(
      {
        success: false,
        needsGmailAuth: true,
        errorCode: 'DISCONNECTED',
        diagnosis: 'disconnected',
        message: 'Connect Gmail with read-only permission to sync email notifications.',
      },
      { status: 401 }
    );
  }

  try {
    const url = new URL(request.url);
    const q = url.searchParams.get('q') || '';
    const filter = url.searchParams.get('filter') || 'all';
    const maxResults = Number(url.searchParams.get('maxResults') || '15');
    const pageToken = url.searchParams.get('pageToken') || undefined;

    const result = await fetchHydratedGmailMetadata(resolved.accessToken, {
      q,
      filter,
      maxResults,
      pageToken,
    });
    const syncedSet = getSyncedGmailIds(auth.user.userId);

    return Response.json({
      success: true,
      message: 'Gmail metadata loaded (read-only).',
      data: {
        emailAddress: result.emailAddress,
        historyId: result.historyId,
        nextPageToken: result.nextPageToken,
        unreadTotal: result.unreadTotal,
        syncedCount: syncedSet.size,
        tokenSource: resolved.tokenSource,
        messages: result.messages.map((m) => ({
          ...m,
          syncedToFeed: syncedSet.has(m.id),
        })),
      },
    });
  } catch (err: any) {
    const httpStatus = typeof err?.httpStatus === 'number' ? err.httpStatus : 500;
    const diagnosis = err?.diagnosis || 'unknown_error';
    return Response.json(
      {
        success: false,
        needsGmailAuth: httpStatus === 401,
        errorCode: String(diagnosis).toUpperCase(),
        diagnosis,
        httpStatus,
        googleReason: err?.googleReason || `HTTP_${httpStatus}`,
        googleStatus: err?.googleStatus || '',
        consoleAction: err?.consoleAction || '',
        message: err?.message || 'Unable to load Gmail metadata.',
      },
      { status: httpStatus >= 400 && httpStatus < 600 ? httpStatus : 500 }
    );
  }
}

export async function POST(request: Request) {
  const auth = authenticateUserRequest(request);
  if (!auth.ok || !auth.user) {
    return auth.response!;
  }

  const rate = await enforceRateLimit(`gmail_sync:${auth.user.userId}`, 30, 60);
  if (!rate.allowed) {
    return Response.json(
      {
        success: false,
        diagnosis: 'rate_limited',
        googleReason: 'gateway_rate_limit',
        message: 'Too many Gmail sync requests. Please wait a minute.',
      },
      { status: 429 }
    );
  }

  let resolved: { accessToken: string; tokenSource: 'server_pkce' | 'browser_session' } | null = null;
  try {
    resolved = await resolveActiveGmailToken(auth.user.userId, request);
  } catch (err: any) {
    return Response.json(
      {
        success: false,
        needsGmailAuth: true,
        errorCode: 'TOKEN_EXPIRED',
        diagnosis: 'token_expired',
        httpStatus: err?.httpStatus || 401,
        googleReason: err?.googleReason || 'invalid_grant',
        message: err?.message || 'Session expired — click Reconnect Gmail to continue.',
      },
      { status: 401 }
    );
  }

  if (!resolved) {
    return Response.json(
      {
        success: false,
        needsGmailAuth: true,
        errorCode: 'DISCONNECTED',
        diagnosis: 'disconnected',
        message: 'Please connect Gmail first.',
      },
      { status: 401 }
    );
  }

  const rawBody = await request.json().catch(() => null);
  const parsed = GmailActionSchema.safeParse(rawBody);
  if (!parsed.success) {
    return Response.json(
      {
        success: false,
        message: 'Only read-only notification sync/poll is enabled under least-privilege gmail.readonly.',
      },
      { status: 400 }
    );
  }

  const userId = auth.user.userId;
  const body = parsed.data;

  try {
    const syncedSet = getSyncedGmailIds(userId);
    let messages: RiskScoredGmailMessage[] = [];
    let emailAddress: string | null = null;
    let unreadTotal = 0;
    let historyId: string | null = null;

    if (body.action === 'poll') {
      const polled = await pollGmailForNewMessages(resolved.accessToken, {
        sinceHistoryId: body.sinceHistoryId,
        onlyUnread: body.onlyUnread,
        maxBatch: body.maxBatch,
      });
      messages = polled.messages;
      emailAddress = polled.emailAddress;
      unreadTotal = polled.unreadTotal;
      historyId = polled.historyId;
    } else {
      const hydrated = await fetchHydratedGmailMetadata(resolved.accessToken, {
        filter: body.onlyUnread ? 'unread' : 'all',
        maxResults: 15,
      });
      messages = hydrated.messages;
      emailAddress = hydrated.emailAddress;
      unreadTotal = hydrated.unreadTotal;
      historyId = hydrated.historyId;
    }

    const fresh = filterNewGmailMessagesForSync(messages, syncedSet, {
      onlyUnread: body.onlyUnread,
      maxBatch: body.maxBatch,
    }) as RiskScoredGmailMessage[];

    const ingestedIds: string[] = [];
    for (const msg of fresh) {
      const notifId = await ingestGmailAlertInMemory(userId, msg);
      syncedSet.add(msg.id);
      ingestedIds.push(notifId);
    }

    return Response.json({
      success: true,
      message:
        ingestedIds.length > 0
          ? `Synced ${ingestedIds.length} new email alert${ingestedIds.length === 1 ? '' : 's'} (metadata & snippets only).`
          : 'Inbox is up to date — no new unread email alerts since last check.',
      data: {
        syncedNow: ingestedIds.length,
        totalSynced: syncedSet.size,
        emailAddress,
        historyId,
        unreadTotal,
        tokenSource: resolved.tokenSource,
        newMessages: fresh.map((m) => ({
          ...m,
          syncedToFeed: true,
        })),
        messages: messages.map((m) => ({
          ...m,
          syncedToFeed: syncedSet.has(m.id),
        })),
      },
    });
  } catch (err: any) {
    const httpStatus = typeof err?.httpStatus === 'number' ? err.httpStatus : 500;
    const diagnosis = err?.diagnosis || 'unknown_error';
    return Response.json(
      {
        success: false,
        needsGmailAuth: httpStatus === 401,
        errorCode: String(diagnosis).toUpperCase(),
        diagnosis,
        httpStatus,
        googleReason: err?.googleReason || `HTTP_${httpStatus}`,
        googleStatus: err?.googleStatus || '',
        consoleAction: err?.consoleAction || '',
        message: err?.message || 'Gmail sync failed.',
      },
      { status: httpStatus >= 400 && httpStatus < 600 ? httpStatus : 500 }
    );
  }
}

/**
 * Background server-side scheduled poller for users who explicitly opted into
 * Background Server OAuth (encrypted refresh token stored on server).
 * Emits ONLY alert metadata (sender, subject, short snippet, risk score/reasons)
 * — NEVER stores or logs raw email bodies.
 */
export function startServerGmailBackgroundPoller(intervalMs = 60_000): void {
  if (global.__aegisServerGmailPollerStarted) return;
  global.__aegisServerGmailPollerStarted = true;

  const runTick = async () => {
    const users = listStoredServerGmailUsers();
    if (users.length === 0) return;

    const historyMap = getServerHistoryMap();

    for (const u of users) {
      try {
        const tok = await resolveServerGmailAccessToken(u.userId);
        if (!tok?.accessToken) continue;

        const prevHistoryId = historyMap.get(u.userId);
        const polled = await pollGmailForNewMessages(tok.accessToken, {
          sinceHistoryId: prevHistoryId,
          onlyUnread: true,
          maxBatch: 6,
        });
        if (polled.historyId) {
          historyMap.set(u.userId, polled.historyId);
        }

        const syncedSet = getSyncedGmailIds(u.userId);
        const fresh = filterNewGmailMessagesForSync(polled.messages, syncedSet, {
          onlyUnread: true,
          maxBatch: 6,
        }) as RiskScoredGmailMessage[];

        for (const msg of fresh) {
          await ingestGmailAlertInMemory(u.userId, msg);
          syncedSet.add(msg.id);
        }
      } catch {
        // Non-fatal per-user background poll error; retry next tick
      }
    }
  };

  const timer = setInterval(() => {
    void runTick();
  }, Math.max(30_000, intervalMs));
  if (typeof timer.unref === 'function') {
    timer.unref();
  }
}
