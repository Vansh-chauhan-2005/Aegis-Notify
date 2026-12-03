/**
 * Adapter that transforms Telegram Bot API updates into the exact shape expected
 * by AegisNotify's EXISTING priority scoring and deduplication engines, and
 * formats processed messages for both the Telegram Live Inbox and main dashboard feed.
 */

import {
  computeTextImportanceScore,
  extractFeaturesFromContent,
} from '../priority/features.js';
import {
  scoreNotification,
  toLegacyNotificationPriority,
} from '../priority/math.js';
import type { LegacyNotificationPriority } from '../priority/types.js';
import {
  globalClientDedupWindow,
  type InMemoryDedupWindow,
} from '../dedup/pipeline.js';
import type { DedupDecisionResult } from '../dedup/types.js';
import type { TelegramMessage, TelegramUpdate } from './telegramBotClient.js';

export type TelegramChatDisplayType = 'private' | 'group' | 'channel';
export type TelegramMediaKind = 'text' | 'photo' | 'document' | 'other';
export type TelegramSampleKind = 'test' | 'urgent' | 'normal' | 'duplicate';

export interface TelegramParsedMessage {
  updateId: number;
  messageId: number;
  chatId: string;
  chatName: string;
  chatType: TelegramChatDisplayType;
  senderId: string;
  senderName: string;
  senderUsername?: string;
  text: string;
  mediaKind: TelegramMediaKind;
  receivedAt: string;
  isChannelPost: boolean;
  isSample?: boolean;
  sampleKind?: TelegramSampleKind;
}

export interface TelegramDashboardFeedAlert {
  notificationId: string;
  eventType: string;
  rawText: string;
  title: string;
  body: string;
  sourceAppId: 'telegram';
  sourceAppName: 'Telegram';
  priority: LegacyNotificationPriority;
  dispatchScore: number;
  timestamp: string;
  ackState: 'PENDING';
  priorityEngine: ReturnType<typeof scoreNotification>;
  isDuplicate: boolean;
  dedupSummary?: string;
  telegramChatId: string;
  telegramChatName: string;
}

export interface TelegramProcessedMessage {
  id: string;
  updateId: number;
  messageId: number;
  chatId: string;
  chatName: string;
  chatType: TelegramChatDisplayType;
  senderId: string;
  senderName: string;
  senderUsername?: string;
  text: string;
  mediaKind: TelegramMediaKind;
  receivedAt: string;
  isNew: boolean;
  isSample: boolean;
  sampleKind?: TelegramSampleKind;
  priorityScore: number; // 0-100 integer display
  dispatchScore: number; // 0-1 model probability
  priorityLabel: LegacyNotificationPriority;
  detectedCategory: string;
  isDuplicate: boolean;
  dedupAction: DedupDecisionResult['action'];
  dedupStage: DedupDecisionResult['stageMatched'];
  dedupSimilarity: number;
  dedupThreadId: string;
  dedupWhy: string;
  dedupBlockedByGuard: DedupDecisionResult['blockedByGuard'];
  dashboardAlert: TelegramDashboardFeedAlert;
}

function normalizeChatType(rawType?: string): TelegramChatDisplayType {
  if (rawType === 'channel') return 'channel';
  if (rawType === 'group' || rawType === 'supergroup') return 'group';
  return 'private';
}

function formatSenderName(msg: TelegramMessage): {
  senderId: string;
  senderName: string;
  senderUsername?: string;
} {
  if (msg.from) {
    const fullName = [msg.from.first_name, msg.from.last_name].filter(Boolean).join(' ').trim();
    const username = msg.from.username ? `@${msg.from.username}` : undefined;
    return {
      senderId: `tg_user_${msg.from.id}`,
      senderName: fullName || username || `User ${msg.from.id}`,
      senderUsername: username,
    };
  }
  if (msg.sender_chat) {
    const username = msg.sender_chat.username ? `@${msg.sender_chat.username}` : undefined;
    return {
      senderId: `tg_chat_${msg.sender_chat.id}`,
      senderName: msg.sender_chat.title || username || `Channel ${msg.sender_chat.id}`,
      senderUsername: username,
    };
  }
  const chatUsername = msg.chat.username ? `@${msg.chat.username}` : undefined;
  return {
    senderId: `tg_chat_${msg.chat.id}`,
    senderName: msg.chat.title || chatUsername || `Chat ${msg.chat.id}`,
    senderUsername: chatUsername,
  };
}

function formatChatName(msg: TelegramMessage): string {
  if (msg.chat.title) return msg.chat.title;
  const full = [msg.chat.first_name, msg.chat.last_name].filter(Boolean).join(' ').trim();
  if (full) return full;
  if (msg.chat.username) return `@${msg.chat.username}`;
  return `Chat ${msg.chat.id}`;
}

/**
 * Extracts normalized fields from a Telegram Update object.
 * Supports `message`, `edited_message`, `channel_post`, `edited_channel_post`,
 * plus photo/document captions (falling back to "[photo]" or "[document]").
 */
export function parseTelegramUpdate(update: TelegramUpdate): TelegramParsedMessage | null {
  const isChannelPost = Boolean(update.channel_post || update.edited_channel_post);
  const msg =
    update.message ??
    update.channel_post ??
    update.edited_message ??
    update.edited_channel_post;

  if (!msg || !msg.chat) {
    return null;
  }

  let mediaKind: TelegramMediaKind = 'text';
  let text = '';

  if (typeof msg.text === 'string' && msg.text.trim().length > 0) {
    mediaKind = 'text';
    text = msg.text.trim();
  } else if (Array.isArray(msg.photo) && msg.photo.length > 0) {
    mediaKind = 'photo';
    text = typeof msg.caption === 'string' && msg.caption.trim()
      ? `[photo] ${msg.caption.trim()}`
      : '[photo]';
  } else if (msg.document) {
    mediaKind = 'document';
    const docLabel = msg.document.file_name ? `[document: ${msg.document.file_name}]` : '[document]';
    text = typeof msg.caption === 'string' && msg.caption.trim()
      ? `${docLabel} ${msg.caption.trim()}`
      : '[document]';
  } else if (typeof msg.caption === 'string' && msg.caption.trim().length > 0) {
    mediaKind = 'other';
    text = msg.caption.trim();
  } else {
    mediaKind = 'other';
    text = '[unsupported message]';
  }

  const sender = formatSenderName(msg);
  const receivedAt =
    typeof msg.date === 'number' && Number.isFinite(msg.date)
      ? new Date(msg.date * 1000).toISOString()
      : new Date().toISOString();

  return {
    updateId: update.update_id,
    messageId: msg.message_id,
    chatId: String(msg.chat.id),
    chatName: formatChatName(msg),
    chatType: normalizeChatType(msg.chat.type),
    senderId: sender.senderId,
    senderName: sender.senderName,
    senderUsername: sender.senderUsername,
    text,
    mediaKind,
    receivedAt,
    isChannelPost,
  };
}

/**
 * Runs a parsed Telegram message through AegisNotify's EXISTING priority scoring
 * engine (`computeTextImportanceScore` -> `extractFeaturesFromContent` -> `scoreNotification`)
 * and EXISTING deduplication pipeline (`InMemoryDedupWindow.processNotification`).
 */
export async function evaluateTelegramMessageThroughAegisPipeline(
  parsed: TelegramParsedMessage,
  opts?: {
    userId?: string;
    dedupWindow?: InMemoryDedupWindow;
  }
): Promise<TelegramProcessedMessage> {
  const userId = opts?.userId || 'telegram_live_user';
  const dedupWindow = opts?.dedupWindow ?? globalClientDedupWindow;

  const notificationId = `tg_${parsed.updateId}_${parsed.messageId}_${Date.now().toString(36)}`;
  const ephemeralText = `${parsed.chatName}: ${parsed.text}`;

  // 1. Call EXISTING priority scoring functions (no rewritten logic)
  const textSignals = computeTextImportanceScore(ephemeralText);
  const features = extractFeaturesFromContent({
    plaintextInMemory: ephemeralText,
    precomputedTextScore: textSignals.textScore,
    category: textSignals.detectedCategory,
    source: 'telegram',
    provenanceTrustScore: parsed.isSample ? 0.65 : 0.78,
    sourceReliability: 0.85,
    elapsedSeconds: 0,
    isAcked: false,
    repeatCount: 1,
    userAffinity: 0.68,
    senderClaimedPriority: 'NORMAL',
  });

  const priorityResult = scoreNotification({
    features,
    elapsedSeconds: 0,
    isAcked: false,
    activeMode: 'GLOBAL_DEFAULT',
  });

  const priorityLabel = toLegacyNotificationPriority(priorityResult.label);
  const priorityScore = Math.round(priorityResult.p * 100);

  // 2. Call EXISTING deduplication pipeline (no rewritten logic)
  const dedupResult = await dedupWindow.processNotification({
    incoming: {
      notificationId,
      userId,
      sourceId: `telegram:${parsed.chatId}`,
      senderId: parsed.senderId,
      category: textSignals.detectedCategory,
      priority: priorityLabel,
      trust: 'GATEWAY_ATTESTED',
      timestampMs: Date.parse(parsed.receivedAt) || Date.now(),
    },
    rawTextInMemory: parsed.text,
    embedder: async () => ({ embedding: null, mode: 'tfidf_lightweight' }),
  });

  const isDuplicate = dedupResult.action === 'MERGE';

  // 3. Build dashboard-ready alert matching LiveNotificationItem shape
  const samplePrefix = parsed.isSample ? '[Sample] ' : '';
  const chatTag =
    parsed.chatType === 'private'
      ? parsed.senderName
      : `${parsed.senderName} in ${parsed.chatName}`;
  const title = `${samplePrefix}Telegram · ${chatTag}`;

  const dashboardAlert: TelegramDashboardFeedAlert = {
    notificationId,
    eventType: parsed.isSample ? 'TELEGRAM_DEMO_MESSAGE' : 'TELEGRAM_BOT_MESSAGE',
    rawText: parsed.text,
    title,
    body: parsed.text,
    sourceAppId: 'telegram',
    sourceAppName: 'Telegram',
    priority: priorityLabel,
    dispatchScore: priorityResult.p,
    timestamp: parsed.receivedAt,
    ackState: 'PENDING',
    priorityEngine: priorityResult,
    isDuplicate,
    dedupSummary: isDuplicate ? dedupResult.whySummary : undefined,
    telegramChatId: parsed.chatId,
    telegramChatName: parsed.chatName,
  };

  return {
    id: notificationId,
    updateId: parsed.updateId,
    messageId: parsed.messageId,
    chatId: parsed.chatId,
    chatName: parsed.chatName,
    chatType: parsed.chatType,
    senderId: parsed.senderId,
    senderName: parsed.senderName,
    senderUsername: parsed.senderUsername,
    text: parsed.text,
    mediaKind: parsed.mediaKind,
    receivedAt: parsed.receivedAt,
    isNew: true,
    isSample: Boolean(parsed.isSample),
    sampleKind: parsed.sampleKind,
    priorityScore,
    dispatchScore: priorityResult.p,
    priorityLabel,
    detectedCategory: textSignals.detectedCategory,
    isDuplicate,
    dedupAction: dedupResult.action,
    dedupStage: dedupResult.stageMatched,
    dedupSimilarity: dedupResult.similarity,
    dedupThreadId: dedupResult.threadId,
    dedupWhy: dedupResult.whySummary,
    dedupBlockedByGuard: dedupResult.blockedByGuard,
    dashboardAlert,
  };
}

let sampleSeq = 900_000;

/**
 * Generates deterministic offline sample Telegram messages for the demo helper buttons:
 * - "test": general sample message clearly marked as a test
 * - "urgent": high-priority operational incident (scores HIGH)
 * - "normal": routine team update (scores MEDIUM/LOW)
 * - "duplicate": exact repeat of the most recent message so existing dedup flags it as duplicate
 */
export function buildSampleTelegramMessage(
  kind: TelegramSampleKind,
  previousMessage?: Pick<
    TelegramProcessedMessage,
    'chatId' | 'chatName' | 'chatType' | 'senderId' | 'senderName' | 'senderUsername' | 'text' | 'mediaKind'
  > | null
): TelegramParsedMessage {
  sampleSeq += 1;
  const nowIso = new Date().toISOString();

  if (kind === 'duplicate' && previousMessage) {
    return {
      updateId: sampleSeq,
      messageId: sampleSeq,
      chatId: previousMessage.chatId,
      chatName: previousMessage.chatName,
      chatType: previousMessage.chatType,
      senderId: previousMessage.senderId,
      senderName: previousMessage.senderName,
      senderUsername: previousMessage.senderUsername,
      text: previousMessage.text,
      mediaKind: previousMessage.mediaKind,
      receivedAt: nowIso,
      isChannelPost: previousMessage.chatType === 'channel',
      isSample: true,
      sampleKind: 'duplicate',
    };
  }

  if (kind === 'urgent') {
    return {
      updateId: sampleSeq,
      messageId: sampleSeq,
      chatId: '-1009001',
      chatName: 'Ops Alerts Group',
      chatType: 'group',
      senderId: 'tg_demo_ops',
      senderName: 'Maya Lin',
      senderUsername: '@mayalin_ops',
      text: 'Action needed: production API latency is elevated — please review the release PR.',
      mediaKind: 'text',
      receivedAt: nowIso,
      isChannelPost: false,
      isSample: true,
      sampleKind: 'urgent',
    };
  }

  if (kind === 'normal') {
    return {
      updateId: sampleSeq,
      messageId: sampleSeq,
      chatId: '900202',
      chatName: 'Alex Rivera',
      chatType: 'private',
      senderId: 'tg_demo_alex',
      senderName: 'Alex Rivera',
      senderUsername: '@alexrivera',
      text: 'Hey friend, just chatted about grabbing coffee next week whenever you have time!',
      mediaKind: 'text',
      receivedAt: nowIso,
      isChannelPost: false,
      isSample: true,
      sampleKind: 'normal',
    };
  }

  if (kind === 'duplicate') {
    // Fallback if user clicks Duplicate before any other message exists
    return {
      updateId: sampleSeq,
      messageId: sampleSeq,
      chatId: '900202',
      chatName: 'Alex Rivera',
      chatType: 'private',
      senderId: 'tg_demo_alex',
      senderName: 'Alex Rivera',
      senderUsername: '@alexrivera',
      text: 'Hey friend, just chatted about grabbing coffee next week whenever you have time!',
      mediaKind: 'text',
      receivedAt: nowIso,
      isChannelPost: false,
      isSample: true,
      sampleKind: 'duplicate',
    };
  }

  // kind === 'test'
  return {
    updateId: sampleSeq,
    messageId: sampleSeq,
    chatId: '900101',
    chatName: 'Aegis Demo Chat',
    chatType: 'private',
    senderId: 'tg_demo_tester',
    senderName: 'Telegram Demo Bot',
    senderUsername: '@aegis_demo',
    text: 'Test message from Telegram Live Inbox — verifying priority scoring, deduplication, and dashboard routing.',
    mediaKind: 'text',
    receivedAt: nowIso,
    isChannelPost: false,
    isSample: true,
    sampleKind: 'test',
  };
}
