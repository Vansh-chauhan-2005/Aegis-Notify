/**
 * Official Telegram Bot API client (browser-compatible, zero external dependencies).
 *
 * Telegram-specific notes:
 * - Every request hits https://api.telegram.org/bot<TOKEN>/<method>.
 * - Calling `deleteWebhook` before starting `getUpdates` avoids HTTP 409 Conflict
 *   errors if the bot previously had a webhook registered.
 * - Long polling uses `getUpdates` with `timeout=25` seconds and `offset=lastUpdateId+1`
 *   so Telegram acknowledges prior updates and never delivers the same update twice.
 * - Tokens are never logged; use `maskTelegramToken` for UI display and
 *   `redactTelegramToken` before recording any error or activity entry.
 */

export const TELEGRAM_API_BASE = 'https://api.telegram.org';
export const TELEGRAM_DEFAULT_POLL_TIMEOUT_SEC = 25;

export interface TelegramBotProfile {
  id: number;
  is_bot: boolean;
  first_name: string;
  username?: string;
}

export interface TelegramUser {
  id: number;
  is_bot?: boolean;
  first_name?: string;
  last_name?: string;
  username?: string;
}

export interface TelegramChat {
  id: number;
  type: 'private' | 'group' | 'supergroup' | 'channel';
  title?: string;
  username?: string;
  first_name?: string;
  last_name?: string;
}

export interface TelegramPhotoSize {
  file_id: string;
  width?: number;
  height?: number;
}

export interface TelegramDocument {
  file_id: string;
  file_name?: string;
  mime_type?: string;
}

export interface TelegramMessage {
  message_id: number;
  from?: TelegramUser;
  sender_chat?: TelegramChat;
  chat: TelegramChat;
  date: number;
  text?: string;
  caption?: string;
  photo?: TelegramPhotoSize[];
  document?: TelegramDocument;
}

export interface TelegramUpdate {
  update_id: number;
  message?: TelegramMessage;
  edited_message?: TelegramMessage;
  channel_post?: TelegramMessage;
  edited_channel_post?: TelegramMessage;
}

interface TelegramApiEnvelope<T> {
  ok: boolean;
  result?: T;
  error_code?: number;
  description?: string;
  parameters?: {
    retry_after?: number;
  };
}

export type TelegramApiErrorKind =
  | 'invalid_token'
  | 'conflict_409'
  | 'rate_limit'
  | 'network'
  | 'aborted'
  | 'api_error';

export class TelegramApiError extends Error {
  readonly kind: TelegramApiErrorKind;
  readonly statusCode?: number;
  readonly retryAfterSec?: number;

  constructor(
    kind: TelegramApiErrorKind,
    message: string,
    opts?: { statusCode?: number; retryAfterSec?: number }
  ) {
    super(message);
    this.name = 'TelegramApiError';
    this.kind = kind;
    this.statusCode = opts?.statusCode;
    this.retryAfterSec = opts?.retryAfterSec;
  }
}

export type TelegramFetchFn = typeof fetch;

/**
 * Masks a Telegram bot token so only the last 4 characters are shown in the UI.
 */
export function maskTelegramToken(token: string): string {
  const trimmed = String(token || '').trim();
  if (!trimmed) return '';
  if (trimmed.length <= 4) return '••••';
  return `••••••••${trimmed.slice(-4)}`;
}

/**
 * Strips any occurrence of a bot token (or URL containing /bot<TOKEN>/) from logs/errors.
 */
export function redactTelegramToken(text: string, token?: string | null): string {
  let out = String(text || '');
  if (token && token.trim().length > 0) {
    out = out.split(token.trim()).join('[REDACTED_TOKEN]');
  }
  // Defensive pattern covering Telegram bot token format (<digits>:<30+ chars>)
  out = out.replace(/bot\d{5,15}:[A-Za-z0-9_-]{20,}/g, 'bot[REDACTED_TOKEN]');
  out = out.replace(/\b\d{5,15}:[A-Za-z0-9_-]{20,}\b/g, '[REDACTED_TOKEN]');
  return out;
}

/**
 * Basic structural sanity check before calling Telegram API (e.g. 123456789:AAH...).
 */
export function validateBotTokenFormat(token: string): { ok: true; token: string } | { ok: false; message: string } {
  const cleaned = String(token || '').trim();
  if (!cleaned) {
    return { ok: false, message: 'Please paste your Telegram bot token from @BotFather.' };
  }
  if (!/^\d{5,15}:[A-Za-z0-9_-]{20,}$/.test(cleaned)) {
    return {
      ok: false,
      message: 'Invalid token format. Telegram bot tokens look like 123456789:ABCdefGHIjklMNO...',
    };
  }
  return { ok: true, token: cleaned };
}

async function callTelegramApi<T>(params: {
  token: string;
  method: string;
  body?: Record<string, unknown>;
  signal?: AbortSignal;
  fetchImpl?: TelegramFetchFn;
}): Promise<T> {
  const fetchFn = params.fetchImpl ?? fetch;
  const url = `${TELEGRAM_API_BASE}/bot${encodeURIComponent(params.token)}/${params.method}`;

  let response: Response;
  try {
    response = await fetchFn(url, {
      method: params.body ? 'POST' : 'GET',
      headers: params.body ? { 'Content-Type': 'application/json' } : undefined,
      body: params.body ? JSON.stringify(params.body) : undefined,
      signal: params.signal,
    });
  } catch (err: unknown) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new TelegramApiError('aborted', 'Telegram request cancelled.');
    }
    if (err && typeof err === 'object' && (err as { name?: string }).name === 'AbortError') {
      throw new TelegramApiError('aborted', 'Telegram request cancelled.');
    }
    const rawMsg = err instanceof Error ? err.message : 'Network error';
    throw new TelegramApiError(
      'network',
      `Network error reaching Telegram Bot API (${redactTelegramToken(rawMsg, params.token)}). Check your internet connection or try the offline demo buttons.`
    );
  }

  let data: TelegramApiEnvelope<T> | null = null;
  try {
    data = (await response.json()) as TelegramApiEnvelope<T>;
  } catch {
    data = null;
  }

  if (!response.ok || !data?.ok) {
    const code = data?.error_code ?? response.status;
    const desc = redactTelegramToken(data?.description || response.statusText || 'Unknown error', params.token);

    if (code === 401 || code === 404) {
      throw new TelegramApiError(
        'invalid_token',
        `Invalid bot token (HTTP ${code}). Verify the token copied from @BotFather and try again.`,
        { statusCode: code }
      );
    }
    if (code === 409) {
      throw new TelegramApiError(
        'conflict_409',
        'Telegram polling conflict (HTTP 409): another webhook or poller is active for this bot.',
        { statusCode: 409 }
      );
    }
    if (code === 429) {
      const retryAfterSec = data?.parameters?.retry_after ?? 5;
      throw new TelegramApiError(
        'rate_limit',
        `Telegram rate limit reached (HTTP 429). Retrying after ${retryAfterSec}s.`,
        { statusCode: 429, retryAfterSec }
      );
    }
    throw new TelegramApiError(
      'api_error',
      `Telegram API error (HTTP ${code}): ${desc}`,
      { statusCode: code }
    );
  }

  return data.result as T;
}

/**
 * Validates the bot token and returns bot identity (first_name, @username).
 */
export async function callTelegramGetMe(
  token: string,
  opts?: { signal?: AbortSignal; fetchImpl?: TelegramFetchFn }
): Promise<TelegramBotProfile> {
  return callTelegramApi<TelegramBotProfile>({
    token,
    method: 'getMe',
    signal: opts?.signal,
    fetchImpl: opts?.fetchImpl,
  });
}

/**
 * Clears any active webhook before calling `getUpdates` so Telegram does not return HTTP 409.
 */
export async function callTelegramDeleteWebhook(
  token: string,
  opts?: { dropPendingUpdates?: boolean; signal?: AbortSignal; fetchImpl?: TelegramFetchFn }
): Promise<boolean> {
  return callTelegramApi<boolean>({
    token,
    method: 'deleteWebhook',
    body: { drop_pending_updates: Boolean(opts?.dropPendingUpdates) },
    signal: opts?.signal,
    fetchImpl: opts?.fetchImpl,
  });
}

/**
 * Long-polls Telegram for incoming updates.
 * Passing `offset = lastUpdateId + 1` tells Telegram to discard already-processed updates.
 */
export async function callTelegramGetUpdates(
  token: string,
  opts?: {
    offset?: number;
    timeoutSec?: number;
    signal?: AbortSignal;
    fetchImpl?: TelegramFetchFn;
  }
): Promise<TelegramUpdate[]> {
  const timeout = opts?.timeoutSec ?? TELEGRAM_DEFAULT_POLL_TIMEOUT_SEC;
  const body: Record<string, unknown> = {
    timeout,
    // Explicitly subscribe to regular messages, edits, and channel posts
    allowed_updates: ['message', 'edited_message', 'channel_post', 'edited_channel_post'],
  };
  if (typeof opts?.offset === 'number' && opts.offset > 0) {
    body.offset = opts.offset;
  }
  const result = await callTelegramApi<TelegramUpdate[]>({
    token,
    method: 'getUpdates',
    body,
    signal: opts?.signal,
    fetchImpl: opts?.fetchImpl,
  });
  return Array.isArray(result) ? result : [];
}

/**
 * Sends a text reply back to a Telegram chat that has already messaged the bot.
 */
export async function callTelegramSendMessage(
  token: string,
  params: {
    chatId: number | string;
    text: string;
    signal?: AbortSignal;
    fetchImpl?: TelegramFetchFn;
  }
): Promise<TelegramMessage> {
  return callTelegramApi<TelegramMessage>({
    token,
    method: 'sendMessage',
    body: {
      chat_id: params.chatId,
      text: params.text,
    },
    signal: params.signal,
    fetchImpl: params.fetchImpl,
  });
}
