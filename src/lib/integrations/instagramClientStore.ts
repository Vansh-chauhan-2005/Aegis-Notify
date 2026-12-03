'use client';

/**
 * Client-side singleton store for READ-ONLY Instagram messages, threads, senders,
 * status machine, real-time notifications, desktop opt-in, sound toggle, and toasts.
 *
 * Subscribes to Firestore ONLY after Firebase Auth is ready (non-blocking on permission errors)
 * and synchronizes immediately via authenticated APIs + WebSocket events.
 */

import { useSyncExternalStore } from 'react';
import { collection, onSnapshot, query, where } from 'firebase/firestore';
import { auth, db } from '../firebase/client.js';
import { safeReadJson } from '../http/safeJson.js';
import type {
  InstagramAttachmentMeta,
  InstagramRiskLevel,
  InstagramSenderTrustLevel,
  InstagramSensitivity,
} from './instagramThreatAnalyzer.js';

export type InstagramConnectionState =
  | 'disconnected'
  | 'connected'
  | 'needs_professional_account'
  | 'missing_permission'
  | 'webhook_not_verified'
  | 'token_expired'
  | 'error';

export type InstagramRetentionDays = 1 | 7 | 30;

export interface InstagramThreadItem {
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

export interface InstagramMessageItem {
  mid: string;
  uid: string;
  senderId: string;
  senderUsername?: string;
  senderDisplayName?: string;
  recipientId: string;
  timestampMs: number;
  receivedAt: string;
  expiresAt: string;
  text: string;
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

export interface InstagramSenderItem {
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

export interface InstagramSettingsView {
  retentionDays: InstagramRetentionDays;
  threatDetectionEnabled: boolean;
  alertOnUnknownSenders: boolean;
  sensitivity: InstagramSensitivity;
}

export interface InstagramSummaryView {
  last24h: { totalMessages: number; unknownSenders: number; flaggedMedium: number; flaggedHigh: number };
  last7d: { totalMessages: number; unknownSenders: number; flaggedMedium: number; flaggedHigh: number };
  topReasons: Array<{ reason: string; count: number }>;
  totalUnread: number;
}

export interface InstagramStatusView {
  state: InstagramConnectionState;
  stateMessage: string;
  connected: boolean;
  account: {
    igUserId: string | null;
    username: string | null;
    displayName: string | null;
    accountType: string | null;
    grantedScopes: string[];
    tokenExpiresAt: string | null;
    webhookSubscribed: boolean;
    webhookVerifiedAt: string | null;
    lastWebhookReceivedAt: string | null;
    connectedAt: string | null;
    updatedAt: string;
  };
  envConfigured: boolean;
  missingEnvVars: string[];
  safeBrowsingEnabled: boolean;
  firestoreAdmin: {
    ready: boolean;
    projectId: string | null;
    credentialSource: string;
    reason?: string;
  };
  webhookCallbackUrl: string;
  oauthRedirectUri: string;
  requestedScopes: string[];
  testSamples: Array<{ id: 'a' | 'b' | 'c' | 'd' | 'e'; label: string; description: string }>;
}

export interface InstagramToastAlert {
  id: string;
  mid: string;
  senderId: string;
  senderLabel: string;
  preview: string;
  trustLevel: InstagramSenderTrustLevel;
  riskLevel: InstagramRiskLevel;
  riskLabel: string;
  reasons: string[];
  isSensitiveSextortion: boolean;
  isTest: boolean;
  createdAt: number;
}

export interface InstagramClientStoreState {
  loading: boolean;
  loadingMessages: boolean;
  error: string | null;
  status: InstagramStatusView | null;
  settings: InstagramSettingsView;
  summary: InstagramSummaryView;
  threads: InstagramThreadItem[];
  senders: InstagramSenderItem[];
  messagesBySender: Record<string, InstagramMessageItem[]>;
  unreadCount: number;
  alertsEnabled: boolean;
  soundEnabled: boolean;
  desktopPermission: 'default' | 'granted' | 'denied' | 'unsupported';
  toastAlerts: InstagramToastAlert[];
  lastWebhookTestResult: {
    ok: boolean;
    message: string;
    checkedAt: string;
  } | null;
}

const PREFS_STORAGE_KEY = 'aegis_instagram_notif_prefs_v1';

function readStoredPrefs(): { alertsEnabled: boolean; soundEnabled: boolean } {
  if (typeof window === 'undefined') return { alertsEnabled: true, soundEnabled: false };
  try {
    const raw = window.localStorage.getItem(PREFS_STORAGE_KEY);
    if (!raw) return { alertsEnabled: true, soundEnabled: false };
    const parsed = JSON.parse(raw);
    return {
      alertsEnabled: typeof parsed?.alertsEnabled === 'boolean' ? parsed.alertsEnabled : true,
      soundEnabled: typeof parsed?.soundEnabled === 'boolean' ? parsed.soundEnabled : false,
    };
  } catch {
    return { alertsEnabled: true, soundEnabled: false };
  }
}

function writeStoredPrefs(prefs: { alertsEnabled: boolean; soundEnabled: boolean }): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(PREFS_STORAGE_KEY, JSON.stringify(prefs));
  } catch {
    // Ignore storage restrictions
  }
}

function getDesktopPermission(): 'default' | 'granted' | 'denied' | 'unsupported' {
  if (typeof window === 'undefined' || typeof Notification === 'undefined') return 'unsupported';
  return Notification.permission;
}

function getAuthToken(): string {
  if (typeof window === 'undefined') return '';
  try {
    return window.localStorage.getItem('aegis_auth_token') || '';
  } catch {
    return '';
  }
}

function playSoftChime(isHighRisk: boolean): void {
  if (typeof window === 'undefined') return;
  try {
    const AudioCtx = window.AudioContext || (window as any).webkitAudioContext;
    if (!AudioCtx) return;
    const ctx = new AudioCtx();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = isHighRisk ? 'triangle' : 'sine';
    osc.frequency.setValueAtTime(isHighRisk ? 740 : 587.33, ctx.currentTime);
    if (isHighRisk) {
      osc.frequency.setValueAtTime(523.25, ctx.currentTime + 0.12);
    }
    gain.gain.setValueAtTime(0.08, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.28);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.3);
  } catch {
    // Ignore autoplay/audio restrictions
  }
}

const EMPTY_SUMMARY: InstagramSummaryView = {
  last24h: { totalMessages: 0, unknownSenders: 0, flaggedMedium: 0, flaggedHigh: 0 },
  last7d: { totalMessages: 0, unknownSenders: 0, flaggedMedium: 0, flaggedHigh: 0 },
  topReasons: [],
  totalUnread: 0,
};

const DEFAULT_SETTINGS: InstagramSettingsView = {
  retentionDays: 7,
  threatDetectionEnabled: true,
  alertOnUnknownSenders: true,
  sensitivity: 'normal',
};

class InstagramClientStore {
  private snapshot: InstagramClientStoreState;
  private listeners = new Set<() => void>();
  private firestoreUnsub: (() => void) | null = null;
  private activeFirestoreUid: string | null = null;
  private seenToastMids = new Set<string>();
  private openThreadCallback: ((senderId: string) => void) | null = null;

  constructor() {
    const prefs = readStoredPrefs();
    this.snapshot = {
      loading: false,
      loadingMessages: false,
      error: null,
      status: null,
      settings: { ...DEFAULT_SETTINGS },
      summary: { ...EMPTY_SUMMARY },
      threads: [],
      senders: [],
      messagesBySender: {},
      unreadCount: 0,
      alertsEnabled: prefs.alertsEnabled,
      soundEnabled: prefs.soundEnabled,
      desktopPermission: getDesktopPermission(),
      toastAlerts: [],
      lastWebhookTestResult: null,
    };
  }

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  getSnapshot = (): InstagramClientStoreState => this.snapshot;

  private update(patch: Partial<InstagramClientStoreState>): void {
    this.snapshot = { ...this.snapshot, ...patch };
    for (const listener of this.listeners) {
      try {
        listener();
      } catch {
        // Ignore subscriber error
      }
    }
  }

  setOpenThreadHandler(handler: ((senderId: string) => void) | null): void {
    this.openThreadCallback = handler;
  }

  /**
   * Starts owner-scoped Firestore onSnapshot ONLY when Firebase Auth is ready and matches uid.
   * Non-blocking: permission errors fall back quietly to server API + WebSocket updates.
   */
  attachFirestoreListenerIfReady(uid: string | undefined): void {
    if (!uid || !auth.currentUser || auth.currentUser.uid !== uid) {
      return;
    }
    if (this.activeFirestoreUid === uid && this.firestoreUnsub) {
      return;
    }
    this.detachFirestoreListener();
    this.activeFirestoreUid = uid;
    try {
      const q = query(collection(db, 'users', uid, 'instagramThreads'), where('uid', '==', uid));
      this.firestoreUnsub = onSnapshot(
        q,
        (snap) => {
          if (snap.empty) return;
          // Refresh via authenticated API so decrypted summaries stay in sync
          void this.refreshThreadsOnly();
        },
        () => {
          // Non-blocking fallback when Firestore Admin hasn't written or rules restrict
        }
      );
    } catch {
      // Non-blocking
    }
  }

  detachFirestoreListener(): void {
    if (this.firestoreUnsub) {
      try {
        this.firestoreUnsub();
      } catch {
        // ignore
      }
      this.firestoreUnsub = null;
    }
    this.activeFirestoreUid = null;
  }

  async refreshAll(): Promise<void> {
    const token = getAuthToken();
    if (!token) return;
    this.update({ loading: true, error: null, desktopPermission: getDesktopPermission() });
    try {
      const [statusRes, threadsRes] = await Promise.all([
        fetch('/api/v1/instagram/status', {
          headers: { Authorization: `Bearer ${token}` },
        }),
        fetch('/api/v1/instagram/threads', {
          headers: { Authorization: `Bearer ${token}` },
        }),
      ]);
      const [statusJson, threadsJson] = await Promise.all([
        safeReadJson(statusRes),
        safeReadJson(threadsRes),
      ]);

      const nextPatch: Partial<InstagramClientStoreState> = { loading: false };
      if (statusRes.ok && statusJson?.success && statusJson?.data) {
        const d = statusJson.data;
        nextPatch.status = d;
        if (d.settings) nextPatch.settings = d.settings;
        if (d.summary) {
          nextPatch.summary = d.summary;
          nextPatch.unreadCount = d.summary.totalUnread ?? 0;
        }
      }
      if (threadsRes.ok && threadsJson?.success && threadsJson?.data) {
        const threads: InstagramThreadItem[] = Array.isArray(threadsJson.data.threads)
          ? threadsJson.data.threads
          : [];
        const senders: InstagramSenderItem[] = Array.isArray(threadsJson.data.senders)
          ? threadsJson.data.senders
          : [];
        nextPatch.threads = threads;
        nextPatch.senders = senders;
        if (threadsJson.data.summary) {
          nextPatch.summary = threadsJson.data.summary;
          nextPatch.unreadCount = threadsJson.data.summary.totalUnread ?? 0;
        } else {
          nextPatch.unreadCount = threads.reduce((s, t) => s + (t.unreadCount || 0), 0);
        }
      }
      this.update(nextPatch);
    } catch (err: any) {
      this.update({
        loading: false,
        error: err?.message || 'Could not load Instagram inbox status.',
      });
    }
  }

  async refreshThreadsOnly(): Promise<void> {
    const token = getAuthToken();
    if (!token) return;
    try {
      const res = await fetch('/api/v1/instagram/threads', {
        headers: { Authorization: `Bearer ${token}` },
      });
      const json = await safeReadJson(res);
      if (res.ok && json?.success && json?.data) {
        const threads: InstagramThreadItem[] = Array.isArray(json.data.threads)
          ? json.data.threads
          : [];
        const senders: InstagramSenderItem[] = Array.isArray(json.data.senders)
          ? json.data.senders
          : [];
        this.update({
          threads,
          senders,
          summary: json.data.summary || this.snapshot.summary,
          unreadCount:
            json.data.summary?.totalUnread ??
            threads.reduce((s, t) => s + (t.unreadCount || 0), 0),
        });
      }
    } catch {
      // Non-fatal
    }
  }

  async loadThreadMessages(senderId: string): Promise<InstagramMessageItem[]> {
    const token = getAuthToken();
    if (!token || !senderId) return [];
    this.update({ loadingMessages: true });
    try {
      const res = await fetch(`/api/v1/instagram/threads/${encodeURIComponent(senderId)}/messages`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      const json = await safeReadJson(res);
      if (res.ok && json?.success && Array.isArray(json?.data?.messages)) {
        const msgs = json.data.messages as InstagramMessageItem[];
        this.update({
          loadingMessages: false,
          messagesBySender: {
            ...this.snapshot.messagesBySender,
            [senderId]: msgs,
          },
        });
        return msgs;
      }
      this.update({ loadingMessages: false });
      return [];
    } catch {
      this.update({ loadingMessages: false });
      return [];
    }
  }

  async markThreadRead(senderId: string): Promise<void> {
    const token = getAuthToken();
    if (!token || !senderId) return;
    const optimisticThreads = this.snapshot.threads.map((t) =>
      t.senderId === senderId ? { ...t, unreadCount: 0, read: true } : t
    );
    const optimisticUnread = optimisticThreads.reduce((s, t) => s + (t.unreadCount || 0), 0);
    this.update({
      threads: optimisticThreads,
      unreadCount: optimisticUnread,
      summary: { ...this.snapshot.summary, totalUnread: optimisticUnread },
    });
    try {
      await fetch(`/api/v1/instagram/threads/${encodeURIComponent(senderId)}/read`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      });
    } catch {
      // Non-fatal
    }
  }

  async setSenderTrust(
    senderId: string,
    trustLevel: 'trusted' | 'muted' | 'unknown'
  ): Promise<{ ok: boolean; message: string }> {
    const token = getAuthToken();
    if (!token || !senderId) return { ok: false, message: 'Sign in required.' };
    try {
      const res = await fetch(`/api/v1/instagram/senders/${encodeURIComponent(senderId)}/trust`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ trustLevel }),
      });
      const json = await safeReadJson(res);
      if (res.ok && json?.success) {
        await this.refreshThreadsOnly();
        if (this.snapshot.messagesBySender[senderId]) {
          await this.loadThreadMessages(senderId);
        }
        return { ok: true, message: json.message || `Marked as ${trustLevel}.` };
      }
      return { ok: false, message: json?.message || 'Could not update sender trust.' };
    } catch (err: any) {
      return { ok: false, message: err?.message || 'Network error updating sender trust.' };
    }
  }

  async removeSender(senderId: string): Promise<void> {
    const token = getAuthToken();
    if (!token || !senderId) return;
    try {
      await fetch(`/api/v1/instagram/senders/${encodeURIComponent(senderId)}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${token}` },
      });
      await this.refreshThreadsOnly();
    } catch {
      // Non-fatal
    }
  }

  async updateSettings(patch: Partial<InstagramSettingsView>): Promise<void> {
    const token = getAuthToken();
    if (!token) return;
    const optimistic = { ...this.snapshot.settings, ...patch };
    this.update({ settings: optimistic });
    try {
      const res = await fetch('/api/v1/instagram/settings', {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(patch),
      });
      const json = await safeReadJson(res);
      if (res.ok && json?.success && json?.data?.settings) {
        this.update({ settings: json.data.settings });
      }
    } catch {
      // Non-fatal
    }
  }

  async startOAuthConnect(): Promise<{ ok: boolean; authorizeUrl?: string; message?: string }> {
    const token = getAuthToken();
    if (!token) return { ok: false, message: 'Sign in first.' };
    try {
      const res = await fetch('/api/v1/instagram/oauth/start?returnTab=instagram', {
        headers: { Authorization: `Bearer ${token}` },
      });
      const json = await safeReadJson(res);
      if (res.ok && json?.success && json?.data?.authorizeUrl) {
        return { ok: true, authorizeUrl: String(json.data.authorizeUrl) };
      }
      return {
        ok: false,
        message: json?.message || 'Instagram OAuth is not configured on this server yet.',
      };
    } catch (err: any) {
      return { ok: false, message: err?.message || 'Network error starting Instagram OAuth.' };
    }
  }

  async resubscribe(): Promise<{ ok: boolean; message: string }> {
    const token = getAuthToken();
    if (!token) return { ok: false, message: 'Sign in required.' };
    try {
      const res = await fetch('/api/v1/instagram/resubscribe', {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      });
      const json = await safeReadJson(res);
      await this.refreshAll();
      return { ok: Boolean(json?.success), message: json?.message || 'Checked subscription.' };
    } catch (err: any) {
      return { ok: false, message: err?.message || 'Failed to re-subscribe.' };
    }
  }

  async testWebhook(): Promise<{ ok: boolean; message: string }> {
    const token = getAuthToken();
    if (!token) return { ok: false, message: 'Sign in required.' };
    try {
      const res = await fetch('/api/v1/instagram/test-webhook', {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      });
      const json = await safeReadJson(res);
      const ok = Boolean(json?.data?.ok);
      const message = json?.data?.message || json?.message || 'Webhook status checked.';
      this.update({
        lastWebhookTestResult: {
          ok,
          message,
          checkedAt: new Date().toISOString(),
        },
      });
      await this.refreshAll();
      return { ok, message };
    } catch (err: any) {
      const msg = err?.message || 'Could not test webhook.';
      this.update({
        lastWebhookTestResult: { ok: false, message: msg, checkedAt: new Date().toISOString() },
      });
      return { ok: false, message: msg };
    }
  }

  async disconnect(): Promise<{ ok: boolean; message: string }> {
    const token = getAuthToken();
    if (!token) return { ok: false, message: 'Sign in required.' };
    try {
      const res = await fetch('/api/v1/instagram/disconnect', {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      });
      const json = await safeReadJson(res);
      await this.refreshAll();
      return { ok: Boolean(json?.success), message: json?.message || 'Disconnected.' };
    } catch (err: any) {
      return { ok: false, message: err?.message || 'Could not disconnect Instagram.' };
    }
  }

  async deleteAllMessages(): Promise<{ ok: boolean; message: string }> {
    const token = getAuthToken();
    if (!token) return { ok: false, message: 'Sign in required.' };
    try {
      const res = await fetch('/api/v1/instagram/messages', {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${token}` },
      });
      const json = await safeReadJson(res);
      this.update({
        threads: [],
        senders: [],
        messagesBySender: {},
        unreadCount: 0,
        toastAlerts: [],
        summary: { ...EMPTY_SUMMARY },
      });
      await this.refreshAll();
      return {
        ok: Boolean(json?.success),
        message: json?.message || 'All Instagram messages deleted.',
      };
    } catch (err: any) {
      return { ok: false, message: err?.message || 'Failed to delete Instagram messages.' };
    }
  }

  async triggerSimulation(
    sampleId: 'a' | 'b' | 'c' | 'd' | 'e'
  ): Promise<{ ok: boolean; senderId?: string; message: string }> {
    const token = getAuthToken();
    if (!token) return { ok: false, message: 'Sign in required.' };
    try {
      const res = await fetch('/api/v1/instagram/simulate', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ sampleId }),
      });
      const json = await safeReadJson(res);
      if (res.ok && json?.success && json?.data) {
        const senderId = String(json.data.senderId || '');
        await this.refreshAll();
        if (senderId) {
          await this.loadThreadMessages(senderId);
        }
        // Trigger local toast if WebSocket did not already deliver it
        if (json.data.alertEmitted && json.data.mid && !this.seenToastMids.has(json.data.mid)) {
          const thread = this.snapshot.threads.find((t) => t.senderId === senderId);
          this.pushToastAndDesktop({
            mid: json.data.mid,
            senderId,
            senderLabel:
              thread?.senderDisplayName ||
              (thread?.senderUsername ? `@${thread.senderUsername}` : senderId),
            preview: thread?.lastMessagePreview || 'New TEST Instagram message',
            trustLevel: json.data.trustLevel,
            riskLevel: json.data.riskLevel,
            riskLabel: json.data.threat?.riskLabel || json.data.riskLevel,
            reasons: Array.isArray(json.data.threat?.reasons)
              ? json.data.threat.reasons.slice(0, 3)
              : [],
            isSensitiveSextortion: Boolean(json.data.threat?.isSensitiveSextortion),
            isTest: true,
          });
        }
        return {
          ok: true,
          senderId,
          message: json.message || `TEST event (${sampleId.toUpperCase()}) sent.`,
        };
      }
      return { ok: false, message: json?.message || 'Simulation failed.' };
    } catch (err: any) {
      return { ok: false, message: err?.message || 'Network error running simulation.' };
    }
  }

  /**
   * Called by the dashboard WebSocket listener whenever an Instagram alert arrives in real time.
   */
  handleRealtimeNotification(msg: any): void {
    const meta = msg?.metadata || {};
    const payload = msg?.sanitizedPayload || {};
    const sourceAppId = meta.sourceAppId || payload.appId;
    if (sourceAppId !== 'instagram') return;

    const mid = String(meta.instagramMid || msg.notificationId || `ig_${Date.now()}`);
    const senderId = String(meta.instagramSenderId || '');
    const trustLevel = (meta.instagramTrustLevel || 'unknown') as InstagramSenderTrustLevel;
    const riskLevel = (meta.instagramRiskLevel || 'NO_WARNING_SIGNS') as InstagramRiskLevel;
    const riskLabel = String(meta.instagramRiskLabel || 'No warning signs found');
    const reasons = Array.isArray(meta.instagramRiskReasons)
      ? meta.instagramRiskReasons.map(String)
      : [];
    const senderLabel = String(meta.instagramSenderLabel || payload.sender || 'Instagram User');
    const preview = String(payload.body || msg.rawText || 'New Instagram message');
    const isSensitiveSextortion = Boolean(meta.instagramIsSensitiveSextortion);
    const isTest = Boolean(meta.instagramIsTest);

    void this.refreshThreadsOnly();
    if (senderId && this.snapshot.messagesBySender[senderId]) {
      void this.loadThreadMessages(senderId);
    }

    if (trustLevel === 'muted') {
      return;
    }

    this.pushToastAndDesktop({
      mid,
      senderId,
      senderLabel,
      preview,
      trustLevel,
      riskLevel,
      riskLabel,
      reasons,
      isSensitiveSextortion,
      isTest,
    });
  }

  private pushToastAndDesktop(input: Omit<InstagramToastAlert, 'id' | 'createdAt'>): void {
    if (!this.snapshot.alertsEnabled) return;
    if (input.trustLevel === 'muted') return;
    if (this.seenToastMids.has(input.mid)) return;
    this.seenToastMids.add(input.mid);

    const toast: InstagramToastAlert = {
      ...input,
      id: `ig_toast_${input.mid}_${Date.now()}`,
      createdAt: Date.now(),
    };

    this.update({
      toastAlerts: [toast, ...this.snapshot.toastAlerts].slice(0, 4),
    });

    if (this.snapshot.soundEnabled) {
      playSoftChime(input.riskLevel === 'HIGH');
    }

    if (
      typeof window !== 'undefined' &&
      typeof Notification !== 'undefined' &&
      Notification.permission === 'granted'
    ) {
      try {
        const prefix = input.isTest ? '[TEST] ' : '';
        const notifTitle =
          input.riskLevel === 'HIGH'
            ? `${prefix}HIGH RISK Instagram DM · ${input.senderLabel}`
            : `${prefix}Instagram DM · ${input.senderLabel}`;
        const n = new Notification(notifTitle, {
          body: input.preview,
          tag: `aegis-ig-${input.mid}`,
        });
        n.onclick = () => {
          window.focus();
          if (input.senderId && this.openThreadCallback) {
            this.openThreadCallback(input.senderId);
          }
          n.close();
        };
      } catch {
        // Ignore restricted Notification environments
      }
    }
  }

  dismissToast(id: string): void {
    this.update({
      toastAlerts: this.snapshot.toastAlerts.filter((t) => t.id !== id),
    });
  }

  setAlertsEnabled(enabled: boolean): void {
    writeStoredPrefs({ alertsEnabled: enabled, soundEnabled: this.snapshot.soundEnabled });
    this.update({ alertsEnabled: enabled });
  }

  setSoundEnabled(enabled: boolean): void {
    writeStoredPrefs({ alertsEnabled: this.snapshot.alertsEnabled, soundEnabled: enabled });
    this.update({ soundEnabled: enabled });
  }

  async enableDesktopNotifications(): Promise<'default' | 'granted' | 'denied' | 'unsupported'> {
    if (typeof window === 'undefined' || typeof Notification === 'undefined') {
      this.update({ desktopPermission: 'unsupported' });
      return 'unsupported';
    }
    try {
      const perm = await Notification.requestPermission();
      this.update({ desktopPermission: perm });
      return perm;
    } catch {
      const current = getDesktopPermission();
      this.update({ desktopPermission: current });
      return current;
    }
  }
}

export const instagramClientStore = new InstagramClientStore();

export function useInstagramStore(): InstagramClientStoreState {
  return useSyncExternalStore(
    instagramClientStore.subscribe,
    instagramClientStore.getSnapshot,
    instagramClientStore.getSnapshot
  );
}
