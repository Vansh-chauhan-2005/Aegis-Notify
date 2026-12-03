import fs from 'fs';
import path from 'path';
import pino from 'pino';
import QRCode from 'qrcode';
import makeWASocket, {
  DisconnectReason,
  fetchLatestBaileysVersion,
  useMultiFileAuthState,
  type WASocket,
} from '@whiskeysockets/baileys';
import { resolveConfinedWhatsappSessionDir } from './whatsappPathSafety.js';
import {
  normalizePhoneForPairingCode,
  normalizeBaileysMessage,
  classifyRealtimeMessagePriority,
  type NormalizedWhatsappMessage,
} from './realtimeHelpers.js';
import { emitRealtimeAppAlert } from './realtimeIngestHelper.js';
import { logSecurityEvent } from '../telemetry/securityLogger.js';

export type WhatsappDirectConnectionState =
  | 'disconnected'
  | 'connecting'
  | 'qr_ready'
  | 'pairing_code'
  | 'connected'
  | 'error';

export interface WhatsappSyncedMessage {
  id: string;
  senderName: string;
  senderPhone: string;
  senderJid: string;
  text: string;
  timestampIso: string;
  isGroup: boolean;
  priority: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  direction: 'inbound' | 'outbound';
}

export interface WhatsappDirectSessionSnapshot {
  status: WhatsappDirectConnectionState;
  qrDataUrl: string | null;
  pairingCode: string | null;
  linkedPhone: string | null;
  linkedName: string | null;
  autoSyncEnabled: boolean;
  syncedCount: number;
  lastMessageAt: string | null;
  lastError: string | null;
  updatedAt: string;
  recentMessages: WhatsappSyncedMessage[];
}

interface InternalWhatsappSession {
  userId: string;
  sock: WASocket | null;
  status: WhatsappDirectConnectionState;
  qrDataUrl: string | null;
  pairingCode: string | null;
  linkedPhone: string | null;
  linkedName: string | null;
  autoSyncEnabled: boolean;
  syncedCount: number;
  lastMessageAt: string | null;
  lastError: string | null;
  updatedAt: string;
  recentMessages: WhatsappSyncedMessage[];
  reconnectTimer: ReturnType<typeof setTimeout> | null;
  reconnectAttempts: number;
  manualDisconnect: boolean;
}

const WA_SESSIONS_BASE_DIR = path.resolve(process.cwd(), '.aegis-wa-sessions');
const silentLogger = pino({ level: 'silent' }) as any;

declare global {
  var __aegisWhatsappDirectSessions: Map<string, InternalWhatsappSession> | undefined;
}

function getSessionsMap(): Map<string, InternalWhatsappSession> {
  if (!global.__aegisWhatsappDirectSessions) {
    global.__aegisWhatsappDirectSessions = new Map<string, InternalWhatsappSession>();
  }
  return global.__aegisWhatsappDirectSessions;
}

function getOrCreateSessionRecord(userId: string): InternalWhatsappSession {
  const map = getSessionsMap();
  let rec = map.get(userId);
  if (!rec) {
    rec = {
      userId,
      sock: null,
      status: 'disconnected',
      qrDataUrl: null,
      pairingCode: null,
      linkedPhone: null,
      linkedName: null,
      autoSyncEnabled: true,
      syncedCount: 0,
      lastMessageAt: null,
      lastError: null,
      updatedAt: new Date().toISOString(),
      recentMessages: [],
      reconnectTimer: null,
      reconnectAttempts: 0,
      manualDisconnect: false,
    };
    map.set(userId, rec);
  }
  return rec;
}

export function getWhatsappDirectSnapshot(userId: string): WhatsappDirectSessionSnapshot {
  const rec = getOrCreateSessionRecord(userId);
  return {
    status: rec.status,
    qrDataUrl: rec.qrDataUrl,
    pairingCode: rec.pairingCode,
    linkedPhone: rec.linkedPhone,
    linkedName: rec.linkedName,
    autoSyncEnabled: rec.autoSyncEnabled,
    syncedCount: rec.syncedCount,
    lastMessageAt: rec.lastMessageAt,
    lastError: rec.lastError,
    updatedAt: rec.updatedAt,
    recentMessages: rec.recentMessages.slice(0, 40),
  };
}

export function setWhatsappAutoSync(userId: string, enabled: boolean): WhatsappDirectSessionSnapshot {
  const rec = getOrCreateSessionRecord(userId);
  rec.autoSyncEnabled = Boolean(enabled);
  rec.updatedAt = new Date().toISOString();
  return getWhatsappDirectSnapshot(userId);
}

/**
 * Pushes a normalized WhatsApp message into AegisNotify's real-time pipeline
 * (Sigmoid priority scoring, Ed25519 server provenance attestation, NotificationLog, and live WebSocket).
 */
export async function ingestWhatsappMessageIntoAegis(
  userId: string,
  msg: NormalizedWhatsappMessage,
  opts?: { isSimulated?: boolean }
): Promise<{ notificationId: string; priority: string; dispatchScore: number }> {
  const rec = getOrCreateSessionRecord(userId);
  const syncedEntry: WhatsappSyncedMessage = {
    id: msg.externalId,
    senderName: msg.senderName,
    senderPhone: msg.senderPhone,
    senderJid: msg.senderJid,
    text: msg.text,
    timestampIso: msg.timestampIso,
    isGroup: msg.isGroup,
    priority: msg.priority,
    direction: 'inbound',
  };

  if (!rec.recentMessages.some((m) => m.id === syncedEntry.id)) {
    rec.recentMessages.unshift(syncedEntry);
    if (rec.recentMessages.length > 60) {
      rec.recentMessages.length = 60;
    }
    rec.syncedCount += 1;
    rec.lastMessageAt = msg.timestampIso;
    rec.updatedAt = new Date().toISOString();
  }

  const notificationId = `wa_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
  const title = `WhatsApp · ${msg.senderName}`;

  return emitRealtimeAppAlert({
    userId,
    notificationId,
    eventType: opts?.isSimulated ? 'WHATSAPP_DIRECT_TEST' : 'WHATSAPP_DIRECT_MESSAGE',
    appId: 'whatsapp',
    appName: 'WhatsApp',
    title,
    body: msg.text,
    sender: msg.senderName,
    fallbackPriority: msg.priority,
    channelTag: 'WHATSAPP_DIRECT',
    extraMetadata: {
      senderName: msg.senderName,
      senderPhone: msg.senderPhone,
      senderJid: msg.senderJid,
      isGroup: msg.isGroup,
      directLinked: !opts?.isSimulated,
      isTestAlert: Boolean(opts?.isSimulated),
    },
  });
}

function cleanupSocketOnly(rec: InternalWhatsappSession) {
  if (rec.reconnectTimer) {
    clearTimeout(rec.reconnectTimer);
    rec.reconnectTimer = null;
  }
  if (rec.sock) {
    try {
      rec.sock.ev.removeAllListeners('connection.update');
      rec.sock.ev.removeAllListeners('creds.update');
      rec.sock.ev.removeAllListeners('messages.upsert');
      rec.sock.end(undefined);
    } catch {
      // Ignore close errors
    }
    rec.sock = null;
  }
}

/**
 * Starts a direct WhatsApp Web multi-device session (NO Meta Business App required).
 * Mode 'qr' emits a scannable QR code data URL; mode 'pairing' emits an 8-digit phone pairing code.
 */
export async function startWhatsappDirectSession(
  userId: string,
  opts: { mode: 'qr' | 'pairing'; phoneNumber?: string; resetAuth?: boolean }
): Promise<WhatsappDirectSessionSnapshot> {
  const rec = getOrCreateSessionRecord(userId);
  rec.manualDisconnect = false;
  rec.lastError = null;

  let pairingDigits: string | null = null;
  if (opts.mode === 'pairing') {
    const check = normalizePhoneForPairingCode(opts.phoneNumber || '');
    if (!check.valid) {
      throw new Error(check.error || 'Invalid phone number for WhatsApp pairing code.');
    }
    pairingDigits = check.digits;
  }

  const sessionDir = resolveConfinedWhatsappSessionDir(WA_SESSIONS_BASE_DIR, userId);

  cleanupSocketOnly(rec);

  if (opts.resetAuth) {
    try {
      fs.rmSync(sessionDir, { recursive: true, force: true });
    } catch {
      // Ignore cleanup errors
    }
  }

  fs.mkdirSync(sessionDir, { recursive: true });

  rec.status = 'connecting';
  rec.qrDataUrl = null;
  rec.pairingCode = null;
  rec.updatedAt = new Date().toISOString();

  const { state, saveCreds } = await useMultiFileAuthState(sessionDir);

  let version: [number, number, number] | undefined;
  try {
    const latest = await Promise.race([
      fetchLatestBaileysVersion(),
      new Promise<null>((resolve) => setTimeout(() => resolve(null), 4000)),
    ]);
    if (latest && Array.isArray((latest as any).version)) {
      version = (latest as any).version;
    }
  } catch {
    // Use bundled default version if remote lookup is unavailable
  }

  const sock = makeWASocket({
    ...(version ? { version } : {}),
    auth: state,
    logger: silentLogger,
    printQRInTerminal: false,
    browser: ['AegisNotify Hub', 'Chrome', '128.0.0'],
    syncFullHistory: false,
    markOnlineOnConnect: false,
    connectTimeoutMs: 25_000,
  });

  rec.sock = sock;

  sock.ev.on('creds.update', async () => {
    try {
      await saveCreds();
    } catch {
      // Non-fatal
    }
  });

  let pairingRequested = false;

  sock.ev.on('connection.update', async (update) => {
    const { connection, lastDisconnect, qr } = update;

    if (qr) {
      if (opts.mode === 'pairing' && pairingDigits && !pairingRequested && !sock.authState.creds.registered) {
        pairingRequested = true;
        try {
          const code = await sock.requestPairingCode(pairingDigits);
          const formatted =
            code && code.length === 8 ? `${code.slice(0, 4)}-${code.slice(4)}` : String(code || '');
          rec.pairingCode = formatted;
          rec.qrDataUrl = null;
          rec.status = 'pairing_code';
          rec.updatedAt = new Date().toISOString();
        } catch (err: any) {
          rec.lastError =
            err?.message || 'Could not request 8-digit pairing code. Try QR code linking instead.';
          rec.status = 'error';
          rec.updatedAt = new Date().toISOString();
        }
      } else if (opts.mode === 'qr') {
        try {
          rec.qrDataUrl = await QRCode.toDataURL(qr, {
            width: 280,
            margin: 2,
            color: { dark: '#16161D', light: '#FFFFFF' },
          });
          rec.pairingCode = null;
          rec.status = 'qr_ready';
          rec.lastError = null;
          rec.updatedAt = new Date().toISOString();
        } catch {
          rec.lastError = 'Failed to generate QR image.';
        }
      }
    }

    if (connection === 'open') {
      rec.status = 'connected';
      rec.qrDataUrl = null;
      rec.pairingCode = null;
      rec.lastError = null;
      rec.reconnectAttempts = 0;
      const rawId = sock.user?.id || '';
      rec.linkedPhone = rawId ? rawId.split(':')[0].split('@')[0] : rec.linkedPhone;
      rec.linkedName = sock.user?.name || 'WhatsApp Linked Device';
      rec.updatedAt = new Date().toISOString();

      logSecurityEvent({
        eventType: 'CONNECTION_CREATED',
        severity: 'info',
        result: 'success',
        userId,
        details: `WhatsApp Direct Linked Device connected (${rec.linkedPhone || 'device'}).`,
      });
    }

    if (connection === 'close') {
      const statusCode = (lastDisconnect?.error as any)?.output?.statusCode;
      const loggedOut = statusCode === DisconnectReason.loggedOut;

      if (rec.manualDisconnect || loggedOut) {
        rec.status = 'disconnected';
        rec.qrDataUrl = null;
        rec.pairingCode = null;
        rec.linkedPhone = null;
        rec.linkedName = null;
        rec.updatedAt = new Date().toISOString();
        if (loggedOut) {
          try {
            fs.rmSync(sessionDir, { recursive: true, force: true });
          } catch {
            // ignore
          }
        }
        return;
      }

      // Auto-reconnect up to 3 times on transient drops (e.g. post-scan restartRequired 515)
      if (rec.reconnectAttempts < 3) {
        rec.reconnectAttempts += 1;
        rec.status = 'connecting';
        rec.updatedAt = new Date().toISOString();
        rec.reconnectTimer = setTimeout(() => {
          void startWhatsappDirectSession(userId, { mode: opts.mode, phoneNumber: opts.phoneNumber }).catch(
            () => {}
          );
        }, 1800);
      } else {
        rec.status = 'error';
        rec.lastError =
          'WhatsApp direct link disconnected or could not reach WhatsApp servers from this host. Click Retry or generate a fresh QR code.';
        rec.updatedAt = new Date().toISOString();
      }
    }
  });

  sock.ev.on('messages.upsert', async (event) => {
    if (!rec.autoSyncEnabled) return;
    if (event.type !== 'notify' && event.type !== 'append') return;
    for (const rawMsg of event.messages || []) {
      const normalized = normalizeBaileysMessage(rawMsg);
      if (!normalized) continue;
      try {
        await ingestWhatsappMessageIntoAegis(userId, normalized);
      } catch (err) {
        console.warn('[WhatsApp Direct] Failed to ingest incoming message:', err);
      }
    }
  });

  // Give Baileys up to 3.5 seconds to produce initial QR / pairing code / open event before returning snapshot
  const waitDeadline = Date.now() + 3500;
  while (Date.now() < waitDeadline) {
    const currentStatus = rec.status as WhatsappDirectConnectionState;
    if (
      currentStatus === 'qr_ready' ||
      currentStatus === 'pairing_code' ||
      currentStatus === 'connected' ||
      currentStatus === 'error'
    ) {
      break;
    }
    await new Promise((r) => setTimeout(r, 150));
  }

  return getWhatsappDirectSnapshot(userId);
}

/**
 * Disconnects and wipes the user's direct WhatsApp Web session cleanly.
 */
export async function disconnectWhatsappDirectSession(
  userId: string
): Promise<WhatsappDirectSessionSnapshot> {
  const rec = getOrCreateSessionRecord(userId);
  rec.manualDisconnect = true;

  if (rec.sock) {
    try {
      await rec.sock.logout();
    } catch {
      // Socket may not be authenticated yet
    }
  }
  cleanupSocketOnly(rec);

  try {
    const sessionDir = resolveConfinedWhatsappSessionDir(WA_SESSIONS_BASE_DIR, userId);
    fs.rmSync(sessionDir, { recursive: true, force: true });
  } catch {
    // Ignore cleanup errors
  }

  rec.status = 'disconnected';
  rec.qrDataUrl = null;
  rec.pairingCode = null;
  rec.linkedPhone = null;
  rec.linkedName = null;
  rec.lastError = null;
  rec.updatedAt = new Date().toISOString();

  logSecurityEvent({
    eventType: 'CONNECTION_REMOVED',
    severity: 'info',
    result: 'success',
    userId,
    details: 'WhatsApp Direct Linked Device disconnected and local session cleared.',
  });

  return getWhatsappDirectSnapshot(userId);
}

/**
 * Sends a real WhatsApp message over the user's active direct-linked WhatsApp socket.
 */
export async function sendDirectWhatsappMessage(
  userId: string,
  recipientPhone: string,
  messageText: string
): Promise<{ sent: boolean; jid: string; messageId: string }> {
  const rec = getOrCreateSessionRecord(userId);
  if (!rec.sock || rec.status !== 'connected') {
    throw new Error('WhatsApp is not linked yet. Scan the QR code or enter a pairing code first.');
  }
  const phoneCheck = normalizePhoneForPairingCode(recipientPhone);
  if (!phoneCheck.valid) {
    throw new Error(phoneCheck.error || 'Enter a valid recipient phone number with country code.');
  }
  const cleanText = String(messageText || '').trim().slice(0, 1000);
  if (!cleanText) {
    throw new Error('Message text cannot be empty.');
  }

  const jid = `${phoneCheck.digits}@s.whatsapp.net`;
  const sentRes = await rec.sock.sendMessage(jid, { text: cleanText });
  const messageId = sentRes?.key?.id || `wa_out_${Date.now()}`;

  rec.recentMessages.unshift({
    id: messageId,
    senderName: 'You',
    senderPhone: phoneCheck.digits,
    senderJid: jid,
    text: cleanText,
    timestampIso: new Date().toISOString(),
    isGroup: false,
    priority: classifyRealtimeMessagePriority(cleanText),
    direction: 'outbound',
  });
  rec.updatedAt = new Date().toISOString();

  return { sent: true, jid, messageId };
}
