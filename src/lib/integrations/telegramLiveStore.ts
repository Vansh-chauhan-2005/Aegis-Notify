/**
 * App-level singleton store for the Telegram Live Inbox.
 *
 * Security & Storage rules:
 * - Bot token is never hardcoded.
 * - Token lives in memory by default; persisted to localStorage ONLY when
 *   "Remember on this device" is explicitly enabled.
 * - Full token is NEVER logged to console or the activity log; UI shows only
 *   the last 4 characters via `maskTelegramToken`.
 * - Disconnect stops polling immediately, aborts any in-flight long-poll fetch,
 *   and wipes both in-memory and localStorage tokens.
 */

import { useSyncExternalStore } from 'react';
import {
  callTelegramDeleteWebhook,
  callTelegramGetMe,
  callTelegramGetUpdates,
  callTelegramSendMessage,
  maskTelegramToken,
  redactTelegramToken,
  TELEGRAM_DEFAULT_POLL_TIMEOUT_SEC,
  TelegramApiError,
  validateBotTokenFormat,
  type TelegramBotProfile,
  type TelegramFetchFn,
} from './telegramBotClient.js';
import {
  buildSampleTelegramMessage,
  evaluateTelegramMessageThroughAegisPipeline,
  parseTelegramUpdate,
  type TelegramChatDisplayType,
  type TelegramDashboardFeedAlert,
  type TelegramProcessedMessage,
  type TelegramSampleKind,
} from './telegramAlertAdapter.js';
import type { InMemoryDedupWindow } from '../dedup/pipeline.js';

export const TELEGRAM_TOKEN_STORAGE_KEY = 'aegis_telegram_bot_token_v1';
export const TELEGRAM_POLL_BACKOFF_MS = [2000, 5000, 12000, 25000, 30000] as const;

export type TelegramConnectionStatus = 'disconnected' | 'connecting' | 'connected' | 'error';

export interface TelegramKnownChat {
  chatId: string;
  chatName: string;
  chatType: TelegramChatDisplayType;
  lastSenderName: string;
  lastMessageAt: string;
  isSampleOnly: boolean;
}

export interface TelegramActivityLogEntry {
  id: string;
  timestamp: string;
  level: 'info' | 'success' | 'warn' | 'error';
  message: string;
}

export interface TelegramLiveStoreSnapshot {
  status: TelegramConnectionStatus;
  bot: TelegramBotProfile | null;
  maskedToken: string;
  rememberOnDevice: boolean;
  isPolling: boolean;
  lastCheckedAt: string | null;
  errorMessage: string | null;
  retryDelayMs: number | null;
  messages: TelegramProcessedMessage[];
  knownChats: TelegramKnownChat[];
  activityLog: TelegramActivityLogEntry[];
  sendingReply: boolean;
  replyFeedback: { type: 'success' | 'error'; text: string } | null;
}

type DashboardAlertHandler = (alert: TelegramDashboardFeedAlert) => void;

export class TelegramLiveStore {
  private listeners = new Set<() => void>();
  private inMemoryToken = '';
  private nextOffset = 0;
  private processedUpdateIds = new Set<number>();
  private pollLoopRunId = 0;
  private activeAbortController: AbortController | null = null;
  private retryTimer: ReturnType<typeof setTimeout> | null = null;
  private dashboardAlertHandler: DashboardAlertHandler | null = null;
  private fetchImpl?: TelegramFetchFn;
  private dedupWindow?: InMemoryDedupWindow;
  private pollTimeoutSec = TELEGRAM_DEFAULT_POLL_TIMEOUT_SEC;

  private snapshot: TelegramLiveStoreSnapshot = {
    status: 'disconnected',
    bot: null,
    maskedToken: '',
    rememberOnDevice: false,
    isPolling: false,
    lastCheckedAt: null,
    errorMessage: null,
    retryDelayMs: null,
    messages: [],
    knownChats: [],
    activityLog: [],
    sendingReply: false,
    replyFeedback: null,
  };

  constructor(opts?: {
    fetchImpl?: TelegramFetchFn;
    dedupWindow?: InMemoryDedupWindow;
    pollTimeoutSec?: number;
  }) {
    this.fetchImpl = opts?.fetchImpl;
    this.dedupWindow = opts?.dedupWindow;
    if (typeof opts?.pollTimeoutSec === 'number') {
      this.pollTimeoutSec = opts.pollTimeoutSec;
    }
  }

  public subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  public getSnapshot = (): TelegramLiveStoreSnapshot => this.snapshot;

  public setDashboardAlertHandler(handler: DashboardAlertHandler | null): void {
    this.dashboardAlertHandler = handler;
  }

  private emit(patch: Partial<TelegramLiveStoreSnapshot>): void {
    this.snapshot = { ...this.snapshot, ...patch };
    for (const listener of this.listeners) {
      listener();
    }
  }

  private appendLog(level: TelegramActivityLogEntry['level'], rawMessage: string): void {
    const safeMsg = redactTelegramToken(rawMessage, this.inMemoryToken);
    const entry: TelegramActivityLogEntry = {
      id: `tglog_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
      timestamp: new Date().toISOString(),
      level,
      message: safeMsg,
    };
    this.emit({
      activityLog: [entry, ...this.snapshot.activityLog].slice(0, 80),
    });
  }

  public getStoredToken(): string {
    if (typeof window === 'undefined') return '';
    try {
      return window.localStorage.getItem(TELEGRAM_TOKEN_STORAGE_KEY) || '';
    } catch {
      return '';
    }
  }

  private saveStoredToken(token: string, remember: boolean): void {
    if (typeof window === 'undefined') return;
    try {
      if (remember && token) {
        window.localStorage.setItem(TELEGRAM_TOKEN_STORAGE_KEY, token);
      } else {
        window.localStorage.removeItem(TELEGRAM_TOKEN_STORAGE_KEY);
      }
    } catch {
      // Ignore storage quota / privacy mode errors
    }
  }

  /**
   * Restores a previously remembered token from localStorage (only if user opted in).
   */
  public async restoreRememberedConnection(): Promise<boolean> {
    if (this.snapshot.status === 'connected' || this.snapshot.status === 'connecting') {
      return true;
    }
    const saved = this.getStoredToken();
    if (!saved) return false;
    return this.connect(saved, true);
  }

  /**
   * Validates the token with `getMe`, clears any existing webhook via `deleteWebhook`
   * (so `getUpdates` won't fail with HTTP 409), and starts long polling.
   */
  public async connect(rawToken: string, rememberOnDevice: boolean): Promise<boolean> {
    const check = validateBotTokenFormat(rawToken);
    if (!check.ok) {
      this.emit({
        status: 'error',
        errorMessage: check.message,
        rememberOnDevice,
      });
      this.appendLog('error', `Token validation failed: ${check.message}`);
      return false;
    }

    this.stopPolling();
    this.inMemoryToken = check.token;
    this.emit({
      status: 'connecting',
      errorMessage: null,
      retryDelayMs: null,
      rememberOnDevice,
      maskedToken: maskTelegramToken(check.token),
      replyFeedback: null,
    });
    this.appendLog('info', `Validating bot token (${maskTelegramToken(check.token)}) via getMe...`);

    try {
      const bot = await callTelegramGetMe(check.token, { fetchImpl: this.fetchImpl });
      this.appendLog(
        'success',
        `getMe succeeded: ${bot.first_name}${bot.username ? ` (@${bot.username})` : ''}`
      );

      // Clear webhook before long polling to prevent HTTP 409 Conflict from getUpdates
      this.appendLog('info', 'Calling deleteWebhook before starting getUpdates long polling...');
      await callTelegramDeleteWebhook(check.token, {
        dropPendingUpdates: false,
        fetchImpl: this.fetchImpl,
      });
      this.appendLog('success', 'deleteWebhook succeeded (long polling ready)');

      this.saveStoredToken(check.token, rememberOnDevice);
      this.emit({
        status: 'connected',
        bot,
        maskedToken: maskTelegramToken(check.token),
        rememberOnDevice,
        errorMessage: null,
      });

      this.startPolling();
      return true;
    } catch (err: unknown) {
      const message =
        err instanceof TelegramApiError
          ? err.message
          : redactTelegramToken(
              err instanceof Error ? err.message : 'Failed to connect Telegram bot.',
              check.token
            );
      this.inMemoryToken = '';
      this.saveStoredToken('', false);
      this.emit({
        status: 'error',
        bot: null,
        maskedToken: '',
        isPolling: false,
        errorMessage: message,
      });
      this.appendLog('error', message);
      return false;
    }
  }

  /**
   * Starts the long-polling loop (`getUpdates`, timeout=25s) with exponential backoff on errors.
   */
  public startPolling(): void {
    if (!this.inMemoryToken || this.snapshot.status !== 'connected') {
      return;
    }
    if (this.snapshot.isPolling) {
      return;
    }

    this.pollLoopRunId += 1;
    const runId = this.pollLoopRunId;
    this.emit({ isPolling: true, errorMessage: null, retryDelayMs: null });
    this.appendLog('info', 'Long polling started (getUpdates, timeout=25s)');

    void this.runPollingLoop(runId);
  }

  /**
   * Stops the long-polling loop and aborts any active HTTP request cleanly.
   */
  public stopPolling(): void {
    const wasPolling = this.snapshot.isPolling;
    this.pollLoopRunId += 1;

    if (this.retryTimer) {
      clearTimeout(this.retryTimer);
      this.retryTimer = null;
    }
    if (this.activeAbortController) {
      try {
        this.activeAbortController.abort();
      } catch {
        // Ignore abort errors
      }
      this.activeAbortController = null;
    }

    if (wasPolling || this.snapshot.retryDelayMs !== null) {
      this.emit({ isPolling: false, retryDelayMs: null });
      if (wasPolling) {
        this.appendLog('info', 'Long polling stopped');
      }
    }
  }

  private async runPollingLoop(runId: number): Promise<void> {
    let consecutiveErrors = 0;

    while (runId === this.pollLoopRunId && this.inMemoryToken) {
      const controller = new AbortController();
      this.activeAbortController = controller;

      try {
        this.appendLog(
          'info',
          `getUpdates called (offset=${this.nextOffset || 'latest'}, timeout=${this.pollTimeoutSec}s)`
        );

        const updates = await callTelegramGetUpdates(this.inMemoryToken, {
          offset: this.nextOffset || undefined,
          timeoutSec: this.pollTimeoutSec,
          signal: controller.signal,
          fetchImpl: this.fetchImpl,
        });

        if (runId !== this.pollLoopRunId) break;

        consecutiveErrors = 0;
        const checkedAt = new Date().toISOString();
        this.emit({
          lastCheckedAt: checkedAt,
          errorMessage: null,
          retryDelayMs: null,
        });

        if (updates.length > 0) {
          this.appendLog('success', `${updates.length} new update${updates.length === 1 ? '' : 's'} received`);
          for (const update of updates) {
            // Advance offset to update_id + 1 so Telegram never re-delivers this update
            if (update.update_id >= this.nextOffset) {
              this.nextOffset = update.update_id + 1;
            }
            if (this.processedUpdateIds.has(update.update_id)) {
              continue;
            }
            this.processedUpdateIds.add(update.update_id);

            const parsed = parseTelegramUpdate(update);
            if (!parsed) continue;
            await this.ingestParsedMessage(parsed);
          }
        }
      } catch (err: unknown) {
        if (runId !== this.pollLoopRunId) break;
        if (err instanceof TelegramApiError && err.kind === 'aborted') {
          break;
        }

        // Stop polling immediately if token was revoked
        if (err instanceof TelegramApiError && err.kind === 'invalid_token') {
          this.emit({
            status: 'error',
            isPolling: false,
            errorMessage: err.message,
            retryDelayMs: null,
          });
          this.appendLog('error', `Polling halted: ${err.message}`);
          break;
        }

        // If a webhook conflict occurs mid-session, attempt deleteWebhook once on next cycle
        if (err instanceof TelegramApiError && err.kind === 'conflict_409') {
          this.appendLog('warn', 'HTTP 409 conflict detected — clearing webhook before retry');
          try {
            await callTelegramDeleteWebhook(this.inMemoryToken, { fetchImpl: this.fetchImpl });
          } catch {
            // Backoff below handles persistent failure
          }
        }

        const backoffIdx = Math.min(consecutiveErrors, TELEGRAM_POLL_BACKOFF_MS.length - 1);
        const delayMs =
          err instanceof TelegramApiError && err.retryAfterSec
            ? err.retryAfterSec * 1000
            : TELEGRAM_POLL_BACKOFF_MS[backoffIdx];
        consecutiveErrors += 1;

        const safeErr =
          err instanceof TelegramApiError
            ? err.message
            : redactTelegramToken(
                err instanceof Error ? err.message : 'Polling error',
                this.inMemoryToken
              );

        this.emit({
          errorMessage: safeErr,
          retryDelayMs: delayMs,
          lastCheckedAt: new Date().toISOString(),
        });
        this.appendLog('warn', `${safeErr} — retrying in ${Math.round(delayMs / 1000)}s`);

        await this.sleepWithCancel(delayMs, runId);
      } finally {
        if (this.activeAbortController === controller) {
          this.activeAbortController = null;
        }
      }
    }
  }

  private sleepWithCancel(ms: number, runId: number): Promise<void> {
    return new Promise((resolve) => {
      if (runId !== this.pollLoopRunId) {
        resolve();
        return;
      }
      this.retryTimer = setTimeout(() => {
        this.retryTimer = null;
        resolve();
      }, ms);
    });
  }

  private async ingestParsedMessage(
    parsed: ReturnType<typeof parseTelegramUpdate> & {}
  ): Promise<TelegramProcessedMessage> {
    const processed = await evaluateTelegramMessageThroughAegisPipeline(parsed, {
      userId: this.snapshot.bot ? `tg_bot_${this.snapshot.bot.id}` : 'telegram_live_user',
      dedupWindow: this.dedupWindow,
    });

    // Clear "new" highlight on older messages beyond top 5 while highlighting fresh arrival
    const existingMessages = this.snapshot.messages.map((m, idx) =>
      idx >= 4 ? { ...m, isNew: false } : m
    );

    // Record chat as eligible for "Send reply" (only chats that have messaged the bot)
    const knownChatMap = new Map<string, TelegramKnownChat>();
    for (const c of this.snapshot.knownChats) {
      knownChatMap.set(c.chatId, c);
    }
    knownChatMap.set(processed.chatId, {
      chatId: processed.chatId,
      chatName: processed.chatName,
      chatType: processed.chatType,
      lastSenderName: processed.senderName,
      lastMessageAt: processed.receivedAt,
      isSampleOnly: processed.isSample,
    });

    const knownChats = Array.from(knownChatMap.values()).sort(
      (a, b) => Date.parse(b.lastMessageAt) - Date.parse(a.lastMessageAt)
    );

    this.emit({
      messages: [processed, ...existingMessages].slice(0, 200),
      knownChats,
    });

    // Log scoring and deduplication outcomes to Live Activity Log
    this.appendLog(
      'info',
      `scored: ${processed.priorityScore} ${processed.priorityLabel} (${processed.detectedCategory}) — "${processed.text.slice(0, 48)}${processed.text.length > 48 ? '…' : ''}"`
    );

    if (processed.isDuplicate) {
      this.appendLog(
        'warn',
        `duplicate skipped (${processed.dedupStage}, ${Math.round(processed.dedupSimilarity * 100)}% match)`
      );
    } else if (processed.dedupBlockedByGuard && processed.dedupSimilarity >= 0.7) {
      this.appendLog(
        'info',
        `kept separate (${processed.dedupBlockedByGuard}) & routed to dashboard feed`
      );
    } else {
      this.appendLog('success', 'routed to dashboard feed (Telegram source)');
    }

    // Push into main dashboard feed without modifying existing dashboard architecture
    if (this.dashboardAlertHandler) {
      this.dashboardAlertHandler(processed.dashboardAlert);
    }

    return processed;
  }

  /**
   * Offline demo helper: injects a clearly marked test/urgent/normal/duplicate message
   * through the EXACT SAME scoring & deduplication pipeline and dashboard feed.
   */
  public async injectDemoMessage(kind: TelegramSampleKind): Promise<TelegramProcessedMessage> {
    const previous = this.snapshot.messages[0] ?? null;
    const sample = buildSampleTelegramMessage(kind, previous);
    this.appendLog('info', `Demo helper triggered: "${kind}" sample message (offline-ready)`);
    return this.ingestParsedMessage(sample);
  }

  /**
   * Sends a reply via Telegram Bot API `sendMessage` ONLY to chats that have messaged the bot.
   */
  public async sendReply(chatId: string, rawText: string): Promise<boolean> {
    const text = String(rawText || '').trim();
    if (!text) {
      this.emit({ replyFeedback: { type: 'error', text: 'Enter a reply message first.' } });
      return false;
    }

    const knownChat = this.snapshot.knownChats.find((c) => c.chatId === chatId);
    if (!knownChat) {
      this.emit({
        replyFeedback: {
          type: 'error',
          text: 'Replies can only be sent to chats that have already messaged your bot.',
        },
      });
      return false;
    }

    if (knownChat.isSampleOnly || !this.inMemoryToken || this.snapshot.status !== 'connected') {
      this.appendLog(
        'info',
        `Demo reply simulated to ${knownChat.chatName} (connect a real bot token & message it in Telegram to send live replies)`
      );
      this.emit({
        replyFeedback: {
          type: 'success',
          text: knownChat.isSampleOnly
            ? `Simulated reply logged for demo chat "${knownChat.chatName}". Connect a real bot and message it from Telegram to send live replies.`
            : 'Connect your Telegram bot token first to deliver live replies.',
        },
      });
      return true;
    }

    this.emit({ sendingReply: true, replyFeedback: null });
    this.appendLog('info', `sendMessage called for chat ${knownChat.chatName}`);

    try {
      await callTelegramSendMessage(this.inMemoryToken, {
        chatId,
        text,
        fetchImpl: this.fetchImpl,
      });
      this.emit({
        sendingReply: false,
        replyFeedback: {
          type: 'success',
          text: `Reply delivered to ${knownChat.chatName} via Telegram.`,
        },
      });
      this.appendLog('success', `Reply sent to ${knownChat.chatName}`);
      return true;
    } catch (err: unknown) {
      const msg =
        err instanceof TelegramApiError
          ? err.message
          : redactTelegramToken(
              err instanceof Error ? err.message : 'Failed to send Telegram reply.',
              this.inMemoryToken
            );
      this.emit({
        sendingReply: false,
        replyFeedback: { type: 'error', text: msg },
      });
      this.appendLog('error', `sendMessage failed: ${msg}`);
      return false;
    }
  }

  /**
   * Clears the Live Inbox display list ONLY — never alters existing dashboard alert data.
   */
  public clearView(): void {
    this.emit({ messages: [], replyFeedback: null });
    this.appendLog('info', 'Live Inbox view cleared (dashboard alerts untouched)');
  }

  /**
   * Stops polling, clears in-memory and localStorage tokens, and resets connection status.
   */
  public disconnect(): void {
    this.stopPolling();
    this.inMemoryToken = '';
    this.nextOffset = 0;
    this.processedUpdateIds.clear();
    this.saveStoredToken('', false);
    this.emit({
      status: 'disconnected',
      bot: null,
      maskedToken: '',
      rememberOnDevice: false,
      isPolling: false,
      errorMessage: null,
      retryDelayMs: null,
      replyFeedback: null,
    });
    this.appendLog('info', 'Disconnected Telegram bot and cleared stored token');
  }
}

export const telegramLiveStore = new TelegramLiveStore();

export function useTelegramLiveStore(): TelegramLiveStoreSnapshot {
  return useSyncExternalStore(
    telegramLiveStore.subscribe,
    telegramLiveStore.getSnapshot,
    telegramLiveStore.getSnapshot
  );
}
