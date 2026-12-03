import type { CatalogApp } from '../../data/appCatalog.js';

export interface NormalizedWhatsappMessage {
  externalId: string;
  senderJid: string;
  senderName: string;
  senderPhone: string;
  text: string;
  timestampIso: string;
  isGroup: boolean;
  priority: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
}

export interface NormalizedGmailMessage {
  id: string;
  threadId: string;
  from: string;
  to: string;
  subject: string;
  snippet: string;
  date: string;
  internalDateMs: number;
  labelIds: string[];
  isUnread: boolean;
  isStarred: boolean;
  isImportant: boolean;
  priority: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
}

/**
 * Normalizes a phone number into digits-only E.164 format without '+' for Baileys pairing code.
 */
export function normalizePhoneForPairingCode(rawPhone: string): {
  valid: boolean;
  digits: string;
  error?: string;
} {
  const digits = String(rawPhone || '').replace(/\D/g, '');
  if (digits.length < 10 || digits.length > 15) {
    return {
      valid: false,
      digits,
      error: 'Enter a valid phone number with country code (10–15 digits, e.g. 919876543210).',
    };
  }
  return { valid: true, digits };
}

/**
 * Classifies message urgency deterministically from text + optional flags.
 */
export function classifyRealtimeMessagePriority(
  text: string,
  opts?: { isImportant?: boolean }
): 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' {
  const lower = String(text || '').toLowerCase();
  if (
    /\b(otp|verification code|unauthorized|fraud|security alert|breach|emergency|urgent|critical|account suspended|debited|down|outage)\b/.test(
      lower
    )
  ) {
    return 'CRITICAL';
  }
  if (
    opts?.isImportant ||
    /\b(invoice|payment|deadline|asap|meeting|call me|action required|password|login|bank|failed|interview)\b/.test(
      lower
    )
  ) {
    return 'HIGH';
  }
  if (
    /\b(newsletter|unsubscribe|sale|discount|coupon|promo|offer|digest|weekly summary)\b/.test(
      lower
    )
  ) {
    return 'LOW';
  }
  return 'MEDIUM';
}

/**
 * Extracts readable text & metadata from a Baileys incoming message object.
 */
export function normalizeBaileysMessage(msg: any): NormalizedWhatsappMessage | null {
  if (!msg || !msg.key || msg.key.fromMe) return null;
  const senderJid = String(msg.key.remoteJid || '');
  if (!senderJid || senderJid === 'status@broadcast') return null;

  const content = msg.message || {};
  const unwrapped =
    content.ephemeralMessage?.message ||
    content.viewOnceMessage?.message ||
    content.viewOnceMessageV2?.message ||
    content;

  const text = String(
    unwrapped.conversation ||
      unwrapped.extendedTextMessage?.text ||
      unwrapped.imageMessage?.caption ||
      unwrapped.videoMessage?.caption ||
      unwrapped.documentMessage?.caption ||
      unwrapped.buttonsResponseMessage?.selectedDisplayText ||
      unwrapped.listResponseMessage?.title ||
      (unwrapped.imageMessage ? '[Photo received]' : '') ||
      (unwrapped.audioMessage ? '[Voice note received]' : '') ||
      (unwrapped.documentMessage ? '[Document received]' : '') ||
      ''
  ).trim();

  if (!text) return null;

  const isGroup = senderJid.endsWith('@g.us');
  const rawNumber = senderJid.split('@')[0].split(':')[0];
  const senderName = String(msg.pushName || rawNumber || 'WhatsApp Contact').trim().slice(0, 80);
  const tsSec = Number(msg.messageTimestamp || Math.floor(Date.now() / 1000));
  const timestampIso = new Date(
    Number.isFinite(tsSec) && tsSec > 1e12 ? tsSec : tsSec * 1000
  ).toISOString();

  return {
    externalId: String(msg.key.id || `wa_${Date.now()}`),
    senderJid,
    senderName,
    senderPhone: rawNumber,
    text: text.slice(0, 600),
    timestampIso,
    isGroup,
    priority: classifyRealtimeMessagePriority(text),
  };
}

/**
 * Normalizes a raw Gmail API v1 message resource into a clean, safe UI & alert object.
 */
export function normalizeGmailMessage(raw: any): NormalizedGmailMessage {
  const headers: Array<{ name?: string; value?: string }> = Array.isArray(raw?.payload?.headers)
    ? raw.payload.headers
    : [];

  const getHeader = (name: string): string => {
    const target = name.toLowerCase();
    const found = headers.find((h) => String(h?.name || '').toLowerCase() === target);
    return String(found?.value || '').trim();
  };

  const labelIds: string[] = Array.isArray(raw?.labelIds) ? raw.labelIds.map(String) : [];
  const subject = getHeader('Subject') || '(No Subject)';
  const from = getHeader('From') || 'Unknown Sender';
  const to = getHeader('To') || '';
  const date = getHeader('Date') || '';
  const snippet = String(raw?.snippet || '')
    .replace(/&#39;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .trim();

  const internalDateMs = Number(raw?.internalDate) || Date.now();
  const isUnread = labelIds.includes('UNREAD');
  const isStarred = labelIds.includes('STARRED');
  const isImportant = labelIds.includes('IMPORTANT');

  return {
    id: String(raw?.id || ''),
    threadId: String(raw?.threadId || ''),
    from,
    to,
    subject,
    snippet,
    date,
    internalDateMs,
    labelIds,
    isUnread,
    isStarred,
    isImportant,
    priority: classifyRealtimeMessagePriority(`${subject} ${snippet}`, { isImportant }),
  };
}

/**
 * Filters a batch of normalized Gmail messages to return only new unseen message IDs
 * eligible for automated real-time alert syncing (preventing duplicate alerts).
 */
export function filterNewGmailMessagesForSync(
  messages: NormalizedGmailMessage[],
  alreadySyncedIds: Set<string>,
  opts?: { onlyUnread?: boolean; maxBatch?: number }
): NormalizedGmailMessage[] {
  const onlyUnread = opts?.onlyUnread ?? true;
  const maxBatch = opts?.maxBatch ?? 10;
  const fresh: NormalizedGmailMessage[] = [];

  for (const m of messages) {
    if (!m.id || alreadySyncedIds.has(m.id)) continue;
    if (onlyUnread && !m.isUnread) continue;
    fresh.push(m);
    if (fresh.length >= maxBatch) break;
  }

  return fresh;
}

/**
 * Returns the streamlined real-time connection capability mode for any CatalogApp
 * so EVERY app in the App Catalog has a working, real-time connection flow.
 */
export function getAppConnectionMode(app: Pick<CatalogApp, 'id' | 'connectionType'>): {
  mode: 'whatsapp_direct' | 'gmail_oauth' | 'telegram_bot' | 'realtime_webhook';
  badgeLabel: string;
  primaryCta: string;
} {
  if (app.id === 'whatsapp' || app.connectionType === 'whatsapp') {
    return {
      mode: 'whatsapp_direct',
      badgeLabel: 'Direct QR / Pairing',
      primaryCta: 'Connect WhatsApp Directly',
    };
  }
  if (app.id === 'gmail' || app.connectionType === 'gmail') {
    return {
      mode: 'gmail_oauth',
      badgeLabel: 'Live Google Sync',
      primaryCta: 'Connect Gmail Inbox',
    };
  }
  if (app.id === 'telegram' || app.connectionType === 'telegram') {
    return {
      mode: 'telegram_bot',
      badgeLabel: 'Instant Bot + Webhook',
      primaryCta: 'Connect Telegram',
    };
  }
  return {
    mode: 'realtime_webhook',
    badgeLabel: '1-Click Live Stream',
    primaryCta: 'Connect Live Stream',
  };
}
