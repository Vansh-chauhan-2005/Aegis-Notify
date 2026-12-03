'use client';

import React, { useState, useEffect, useRef } from 'react';
import {
  Mail,
  RefreshCw,
  Search,
  CheckCircle2,
  Unlink,
  Clock,
  Inbox,
  Sparkles,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  Lock,
  Copy,
  Check,
  Activity,
  Bell,
  BellOff,
  Volume2,
  VolumeX,
  Star,
  Flag,
  ChevronDown,
  BookOpen,
} from 'lucide-react';
import AppIconBadge from './AppIconBadge.js';
import EmailReaderModal, { getRiskBadgeStyle } from './EmailReaderModal.js';
import {
  connectGmailWithGoogle,
  consumeGmailRedirectResult,
  disconnectGmailSession,
  getGmailAccessToken,
  isRunningInsideIframe,
  formatFirebasePhoneError,
} from '../lib/firebase/client.js';
import { recordSafeDiagnostic } from '../lib/diagnostics/safeDebugStore.js';
import { safeReadJson } from '../lib/http/safeJson.js';
import { deriveGmailUiState } from '../lib/integrations/gmailSyncState.js';
import {
  DEFAULT_BROWSER_TOKEN_TTL_MS,
  gmailStore,
  isTokenNearExpiry,
  useGmailStore,
} from '../lib/integrations/gmailStore.js';

interface GmailInboxPanelProps {
  compact?: boolean;
  appUserEmail?: string | null;
  autoSyncIntervalSec?: number;
  onAutoSyncIntervalChange?: (sec: number) => void;
  onAlertSynced?: () => void;
  onStatusChanged?: (status: { connected: boolean; email: string | null }) => void;
  externalOpenMessageId?: string | null;
  onExternalOpenHandled?: () => void;
  onAskAiAboutEmail?: (payload: {
    id: string;
    title: string;
    body: string;
    sourceAppName: string;
    priority: string;
  }) => void;
}

export default function GmailInboxPanel({
  compact = false,
  appUserEmail = null,
  autoSyncIntervalSec = 60,
  onAutoSyncIntervalChange,
  onAlertSynced,
  onStatusChanged,
  externalOpenMessageId,
  onExternalOpenHandled,
  onAskAiAboutEmail,
}: GmailInboxPanelProps) {
  // App-level singleton store (persists across tab switches & unmounts)
  const store = useGmailStore();
  const syncSnap = store.snapshot;
  const ui = deriveGmailUiState(syncSnap);

  const [filter, setFilter] = useState<'all' | 'unread' | 'starred' | 'important'>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [readerMessageId, setReaderMessageId] = useState<string | null>(null);
  const [localInterval, setLocalInterval] = useState(autoSyncIntervalSec);
  const [connectingServer, setConnectingServer] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);
  const [copiedUri, setCopiedUri] = useState(false);
  const [desktopPermission, setDesktopPermission] = useState<NotificationPermission | 'unsupported'>(() => {
    if (typeof window === 'undefined' || !('Notification' in window)) return 'unsupported';
    return window.Notification.permission;
  });

  const activeInterval = onAutoSyncIntervalChange ? autoSyncIntervalSec : localInterval;
  const setIntervalChoice = (sec: number) => {
    setLocalInterval(sec);
    onAutoSyncIntervalChange?.(sec);
  };

  const onStatusChangedRef = useRef(onStatusChanged);
  useEffect(() => {
    onStatusChangedRef.current = onStatusChanged;
  }, [onStatusChanged]);

  // Notify parent when store connection state changes
  useEffect(() => {
    onStatusChangedRef.current?.({
      connected: syncSnap.state === 'connected',
      email: syncSnap.email,
    });
  }, [syncSnap.state, syncSnap.email]);

  // Open email reader if triggered from a toast, desktop notification, or Live Alerts card
  useEffect(() => {
    if (externalOpenMessageId) {
      setReaderMessageId(externalOpenMessageId);
      onExternalOpenHandled?.();
    }
  }, [externalOpenMessageId, onExternalOpenHandled]);

  // Mount lifecycle:
  // - Handle ?gmail_connected=1 / ?gmail_error=... callback params once
  // - If returning to Gmail Inbox with a valid unexpired token, show connected IMMEDIATELY
  //   and re-verify quietly in the background without flashing disconnected or clearing the token.
  const didInitRef = useRef(false);
  useEffect(() => {
    if (didInitRef.current || typeof window === 'undefined') return;
    didInitRef.current = true;

    const params = new URLSearchParams(window.location.search);
    const connectedFlag = params.get('gmail_connected');
    const gmailError = params.get('gmail_error');
    const gmailReason = params.get('gmail_reason');
    const gmailHttp = params.get('gmail_http');

    let initialBanner: string | null = null;

    if (connectedFlag === '1') {
      initialBanner = 'Gmail connected via secure server OAuth (read-only). Verifying inbox...';
      gmailStore.setSnapshotTransition({
        state: 'verifying',
        statusMessage: initialBanner,
      });
    } else if (gmailError) {
      const httpNum = gmailHttp ? Number(gmailHttp) : 403;
      const reasonText = gmailReason || gmailError;
      const friendly =
        gmailError === 'access_denied'
          ? 'Google returned 403 / access_denied: your Google account may not be listed as a Test User on the OAuth consent screen, or you cancelled consent.'
          : `Gmail OAuth failed (${gmailError}${gmailReason ? ` · ${gmailReason}` : ''}).`;
      gmailStore.setSnapshotTransition({
        state: 'error',
        httpStatus: Number.isFinite(httpNum) ? httpNum : undefined,
        googleReason: reasonText,
        errorMessage: friendly,
        consoleAction:
          'Check Google Cloud Console → APIs & Services → OAuth consent screen → Test users (add your Gmail address) and verify Gmail API is enabled.',
      });
      recordSafeDiagnostic({
        subsystem: 'google_oauth',
        code: String(reasonText),
        httpStatus: Number.isFinite(httpNum) ? httpNum : undefined,
        summary: friendly,
      });
    }

    if (connectedFlag || gmailError) {
      params.delete('gmail_connected');
      params.delete('gmail_error');
      params.delete('gmail_reason');
      params.delete('gmail_http');
      const nextUrl = `${window.location.pathname}${params.toString() ? `?${params.toString()}` : ''}`;
      window.history.replaceState({}, '', nextUrl);
    }

    if (gmailError) return;

    void (async () => {
      const redirectRes = await consumeGmailRedirectResult().catch(() => null);
      if (redirectRes?.connected) {
        // Hydrate store from redirect result if present
        const current = gmailStore.getState();
        if (!current.accessToken) {
          const tok = getGmailAccessToken();
          if (tok) {
            gmailStore.setBrowserToken(tok, redirectRes.email, Date.now() + DEFAULT_BROWSER_TOKEN_TTL_MS);
          }
        }
      }

      const current = gmailStore.getState();
      const hasValidUnexpiredBrowserToken =
        Boolean(current.accessToken) && !isTokenNearExpiry(current.expiresAtMs, Date.now(), 0);

      if (current.snapshot.state === 'connected' && (hasValidUnexpiredBrowserToken || current.snapshot.tokenSource === 'server_pkce')) {
        // Returning to Gmail Inbox while already connected: stay connected immediately & re-verify quietly!
        void gmailStore.checkStatus({ quiet: true, preserveSuccessMsg: initialBanner ?? undefined });
        if (current.messages.length === 0) {
          void gmailStore.loadInbox({ filter, maxResults: compact ? 8 : 18 });
        }
        return;
      }

      const st = await gmailStore.checkStatus({
        preserveSuccessMsg: initialBanner ?? undefined,
      });
      if (st?.connected) {
        void gmailStore.loadInbox({ filter, maxResults: compact ? 8 : 18 });
      }
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Reload inbox when filter changes while connected
  const prevFilterRef = useRef(filter);
  useEffect(() => {
    if (syncSnap.state === 'connected' && prevFilterRef.current !== filter) {
      prevFilterRef.current = filter;
      void gmailStore.loadInbox({
        filter,
        q: searchQuery,
        maxResults: compact ? 8 : 18,
      });
    }
  }, [syncSnap.state, filter, searchQuery, compact]);

  // Primary: Client-side Google Sign-In with least-privilege gmail.readonly (popup/in-page flow; works in preview iframe)
  const handleConnectBrowserSession = async () => {
    gmailStore.setSnapshotTransition({
      state: 'connecting',
      statusMessage: 'Waiting for Google sign-in consent (gmail.readonly)...',
    });
    try {
      const outcome = await connectGmailWithGoogle(compact ? 'settings' : 'gmail');
      if (outcome.mode === 'redirect_started') {
        gmailStore.setSnapshotTransition({
          state: 'connecting',
          statusMessage: 'Continuing Google sign-in...',
        });
        return;
      }

      // Store token in app-level singleton store FIRST (+ sessionStorage mirror) before any Gmail call
      const resolvedExpiresAtMs =
        outcome.expiresInSec && outcome.expiresInSec > 0
          ? Date.now() + outcome.expiresInSec * 1000
          : Date.now() + DEFAULT_BROWSER_TOKEN_TTL_MS;
      gmailStore.setBrowserToken(outcome.accessToken, outcome.email, resolvedExpiresAtMs);

      // Verify status (automatically falls back to direct browser Gmail profile check if server hiccups)
      const st = await gmailStore.checkStatus({
        tokenOverride: outcome.accessToken,
        allowSilentRefresh: false,
        preserveSuccessMsg: `Connected ${outcome.email} (read-only). Syncing inbox...`,
      });

      // Load inbox directly with the stored token whenever connected (independent of server status route)
      if (st?.connected || gmailStore.getState().snapshot.state === 'connected') {
        await gmailStore.loadInbox({
          filter,
          q: searchQuery,
          maxResults: compact ? 8 : 18,
          tokenOverride: outcome.accessToken,
        });
        const pollRes = await gmailStore.pollNewEmails({
          manual: true,
          tokenOverride: outcome.accessToken,
        });
        if (pollRes.ok) {
          onAlertSynced?.();
        }
      }
    } catch (err: any) {
      const msg = err?.message || formatFirebasePhoneError(err);
      gmailStore.setSnapshotTransition({
        state: 'error',
        httpStatus: err?.code === 'scope_missing' ? 403 : undefined,
        googleReason: err?.code || 'GOOGLE_SIGNIN_ERROR',
        errorMessage: msg,
      });
    }
  };

  // Optional Secondary: Server-side OAuth authorization code + PKCE S256 flow
  const handleConnectServerOAuth = async () => {
    if (isRunningInsideIframe()) {
      gmailStore.setSnapshotTransition({
        state: 'error',
        googleReason: 'IFRAME_REDIRECT_BLOCKED',
        errorMessage:
          'Google blocks full-page OAuth redirects inside embedded preview iframes. Use the primary "Connect Gmail with Google" button above—it works directly in preview without reloading.',
      });
      return;
    }

    setConnectingServer(true);
    gmailStore.setSnapshotTransition({
      state: 'connecting',
      statusMessage: 'Starting server-side PKCE OAuth flow...',
    });
    try {
      const returnTab = compact ? 'settings' : 'gmail';
      const res = await fetch(
        `/api/v1/connect/gmail/start?returnTab=${encodeURIComponent(returnTab)}`,
        { headers: gmailStore.buildHeaders() }
      );
      const json = await safeReadJson(res);
      if (!res.ok || !json?.success || !json?.data?.authUrl) {
        const msg =
          json?.message ||
          'Optional server OAuth secrets are not configured. Use "Connect Gmail with Google" above to connect immediately.';
        gmailStore.setSnapshotTransition({
          state: 'error',
          httpStatus: res.status,
          googleReason: json?.error || json?.errorCode || 'MISSING_OAUTH_SECRETS',
          errorMessage: msg,
          consoleAction:
            'Use "Connect Gmail with Google" above (no extra secrets needed), or add GOOGLE_OAUTH_CLIENT_ID & GOOGLE_OAUTH_CLIENT_SECRET in Settings → Secrets.',
        });
        recordSafeDiagnostic({
          subsystem: 'google_oauth',
          code: String(json?.error || json?.errorCode || `HTTP_${res.status}`),
          httpStatus: res.status,
          summary: msg,
        });
        return;
      }

      gmailStore.setSnapshotTransition({
        state: 'connecting',
        statusMessage: 'Redirecting to Google consent screen (gmail.readonly)...',
      });
      window.location.assign(json.data.authUrl);
    } catch (err: any) {
      gmailStore.setSnapshotTransition({
        state: 'error',
        errorMessage: err?.message || 'Could not start server-side Gmail OAuth.',
      });
    } finally {
      setConnectingServer(false);
    }
  };

  // Explicit Disconnect: revoke at Google + delete server record + clear store & browser memory
  const handleDisconnect = async () => {
    setDisconnecting(true);
    try {
      await gmailStore.disconnect();
      disconnectGmailSession();
      setReaderMessageId(null);
    } finally {
      setDisconnecting(false);
    }
  };

  const handleEnableDesktopNotifications = async () => {
    if (typeof window === 'undefined' || !('Notification' in window)) {
      setDesktopPermission('unsupported');
      return;
    }
    try {
      const result = await window.Notification.requestPermission();
      setDesktopPermission(result);
    } catch {
      // Ignore permission request errors
    }
  };

  const handleManualSync = async () => {
    const res = await gmailStore.pollNewEmails({ manual: true });
    await gmailStore.loadInbox({
      filter,
      q: searchQuery,
      maxResults: compact ? 8 : 18,
    });
    if (res.ok && res.newCount > 0) {
      onAlertSynced?.();
    }
  };

  const activeReaderFallback = store.messages.find((m) => m.id === readerMessageId) || null;

  const statusTone = () => {
    if (ui.headerBadgeTone === 'emerald') return 'bg-emerald-50 text-emerald-700 border-emerald-200';
    if (ui.headerBadgeTone === 'rose') return 'bg-rose-50 text-rose-800 border-rose-200';
    if (ui.headerBadgeTone === 'amber') return 'bg-amber-50 text-amber-900 border-amber-200';
    return 'bg-[#F2ECE2] text-[#464451] border-[#E5DDD0]';
  };

  return (
    <div className="rounded-3xl bg-[#FFFDF9] border border-[#E5DDD0] shadow-xs overflow-hidden">
      {/* Header */}
      <div className="px-6 py-5 border-b border-[#EFE8DC] bg-[#FAF6F0]/80 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3.5">
          <AppIconBadge appId="gmail" size="lg" />
          <div>
            <div className="flex items-center gap-2.5 flex-wrap">
              <h3 className="text-lg font-display font-bold text-[#16161D]">
                Gmail Read-Only Sync
              </h3>
              <span
                className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-semibold border ${statusTone()}`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    ui.headerBadgeTone === 'emerald'
                      ? 'bg-emerald-500 animate-pulse'
                      : ui.headerDotPulse
                      ? 'bg-current animate-pulse'
                      : 'bg-current opacity-60'
                  }`}
                />
                {ui.headerBadgeText}
              </span>
            </div>
            <p className="text-xs text-[#6F6C7A] mt-0.5">
              Least-privilege <code className="font-mono">gmail.readonly</code> inbox alerts, safe in-app reader, and local risk checks. Email bodies are never stored.
            </p>
            {ui.isConnectedView &&
              syncSnap.email &&
              appUserEmail &&
              syncSnap.email.toLowerCase().trim() !== appUserEmail.toLowerCase().trim() && (
                <p className="text-[11px] text-[#464451] mt-1 font-medium">
                  Connected Gmail: <span className="font-semibold text-[#16161D]">{syncSnap.email}</span>{' '}
                  <span className="text-[#6F6C7A]">(signed in as {appUserEmail})</span>
                </p>
              )}
          </div>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <button
            type="button"
            onClick={() => void gmailStore.checkStatus()}
            disabled={store.checkingStatus || ui.isBusy}
            className="px-3 py-2 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] hover:border-[#D9468F] text-xs font-semibold text-[#16161D] flex items-center gap-1.5 disabled:opacity-60 cursor-pointer"
          >
            <Activity
              className={`w-3.5 h-3.5 text-[#D9468F] ${store.checkingStatus ? 'animate-spin' : ''}`}
            />
            {store.checkingStatus ? 'Checking...' : 'Check Status'}
          </button>

          {ui.isConnectedView && (
            <>
              <div className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] text-xs">
                <Clock className="w-3.5 h-3.5 text-[#D9468F]" />
                <label htmlFor="gmail-sync-interval" className="text-[#6F6C7A] font-medium">
                  Auto-Sync:
                </label>
                <select
                  id="gmail-sync-interval"
                  value={activeInterval}
                  onChange={(e) => setIntervalChoice(Number(e.target.value))}
                  className="bg-transparent font-semibold text-[#16161D] focus:outline-none cursor-pointer"
                >
                  <option value={60}>Every 60s</option>
                  <option value={30}>Every 30s</option>
                  <option value={0}>Manual only</option>
                </select>
              </div>
              <button
                type="button"
                onClick={() => void handleManualSync()}
                disabled={store.syncing || store.loadingList}
                className="px-3.5 py-2 rounded-xl bg-[#EA4335] hover:bg-[#D33426] text-white text-xs font-semibold flex items-center gap-1.5 disabled:opacity-60 cursor-pointer"
              >
                <RefreshCw
                  className={`w-3.5 h-3.5 ${store.syncing || store.loadingList ? 'animate-spin' : ''}`}
                />
                {store.syncing ? 'Syncing...' : 'Sync Now'}
              </button>
              <button
                type="button"
                onClick={() => void handleDisconnect()}
                disabled={disconnecting}
                className="px-3 py-2 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] text-xs font-semibold text-[#6F6C7A] hover:text-rose-700 hover:border-rose-200 flex items-center gap-1 cursor-pointer"
              >
                <Unlink className="w-3.5 h-3.5" />
                {disconnecting ? 'Revoking...' : 'Disconnect'}
              </button>
            </>
          )}
        </div>
      </div>

      <div className="p-6 space-y-5">
        {/* Non-blocking transient notice (keeps connected inbox open!) */}
        {ui.showNonBlockingNotice && ui.nonBlockingNoticeText && (
          <div
            role="status"
            className="p-3 rounded-2xl bg-amber-50 border border-amber-200 text-xs text-amber-900 flex items-center justify-between gap-3 flex-wrap"
          >
            <div className="flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0" />
              <span>{ui.nonBlockingNoticeText}</span>
            </div>
            <button
              type="button"
              onClick={() => void gmailStore.checkStatus()}
              className="px-2.5 py-1 rounded-lg bg-white border border-amber-300 text-[11px] font-semibold text-amber-900 cursor-pointer"
            >
              Retry Now
            </button>
          </div>
        )}

        {ui.showErrorBanner && ui.errorBannerText && (
          <div
            role="alert"
            className="p-4 rounded-2xl bg-rose-50 border border-rose-200 text-xs text-rose-900 space-y-2"
          >
            <div className="flex items-start justify-between gap-2 flex-wrap">
              <div className="flex items-start gap-2 font-semibold">
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-rose-700" />
                <span>{ui.errorBannerText}</span>
              </div>
              {(syncSnap.httpStatus || syncSnap.googleReason) && (
                <code className="px-2 py-0.5 rounded bg-rose-100 text-rose-900 font-mono text-[10px]">
                  {syncSnap.httpStatus ? `HTTP ${syncSnap.httpStatus}` : ''}
                  {syncSnap.httpStatus && syncSnap.googleReason ? ' · ' : ''}
                  {syncSnap.googleReason || ''}
                </code>
              )}
            </div>
            {syncSnap.consoleAction && (
              <p className="text-[11px] text-rose-800 pl-6">
                <strong>Console Fix:</strong> {syncSnap.consoleAction}
              </p>
            )}
          </div>
        )}

        {ui.showSuccessBanner && ui.successBannerText && (
          <div
            className={`p-3.5 rounded-2xl border text-xs flex items-start gap-2.5 ${
              ui.isBusy
                ? 'bg-amber-50 border-amber-200 text-amber-900'
                : 'bg-emerald-50 border-emerald-200 text-emerald-800'
            }`}
          >
            {ui.isBusy ? (
              <RefreshCw className="w-4 h-4 shrink-0 mt-0.5 animate-spin" />
            ) : (
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
            )}
            <span>{ui.successBannerText}</span>
          </div>
        )}

        {!ui.isConnectedView ? (
          <div className="rounded-2xl bg-[#FAF6F0] border border-[#E5DDD0] p-6 space-y-5">
            {/* Explicit Read-Only Consent Explanation BEFORE Connecting */}
            <div className="flex items-start gap-3.5">
              <div className="w-12 h-12 rounded-2xl bg-[#EA4335]/10 border border-[#EA4335]/25 flex items-center justify-center text-[#EA4335] shrink-0">
                <Mail className="w-6 h-6" />
              </div>
              <div className="space-y-1">
                <h4 className="text-base font-display font-bold text-[#16161D]">
                  Connect Gmail with Read-Only Privacy Protection
                </h4>
                <p className="text-xs text-[#6F6C7A] leading-relaxed">
                  AegisNotify requests only the least-privilege{' '}
                  <code className="font-mono text-[#16161D]">https://www.googleapis.com/auth/gmail.readonly</code>{' '}
                  scope when you click connect below.
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
              <div className="p-3.5 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] space-y-1.5">
                <div className="font-bold text-emerald-800 flex items-center gap-1.5">
                  <ShieldCheck className="w-4 h-4 text-emerald-600" />
                  What AegisNotify reads
                </div>
                <ul className="space-y-1 text-[#464451] list-disc pl-4 text-[11px]">
                  <li>Sender name/address, Subject line, and Date header</li>
                  <li>Short Gmail preview snippet for alert prioritization & risk checks</li>
                  <li>Inbox / Unread / Starred / Important label flags</li>
                </ul>
              </div>
              <div className="p-3.5 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] space-y-1.5">
                <div className="font-bold text-[#16161D] flex items-center gap-1.5">
                  <Lock className="w-4 h-4 text-[#B52A70]" />
                  What AegisNotify NEVER does
                </div>
                <ul className="space-y-1 text-[#464451] list-disc pl-4 text-[11px]">
                  <li>Email content is fetched only when you open an email, kept in memory, and never stored.</li>
                  <li>Cannot send, delete, archive, label, or modify your emails</li>
                  <li>Encrypted refresh tokens (AES-256-GCM) are revoked on Disconnect</li>
                </ul>
              </div>
            </div>

            {/* Live Gmail Connection Status (derived strictly from syncSnap) */}
            <div className="p-3.5 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] text-[11px] space-y-1.5">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <span className="font-semibold text-[#16161D]">
                  Gmail Connection Status:{' '}
                  <span className="text-[#B52A70]">{ui.statusCardLabel}</span>
                </span>
                <span className="font-mono text-[#6F6C7A]">
                  Mode: Direct Google Sign-In (Read-Only)
                </span>
              </div>
              <p className="text-[#464451]">{ui.statusCardDescription}</p>
              {syncSnap.oauthServerConfigured && syncSnap.redirectUri && (
                <div className="flex items-center justify-between gap-2 pt-1 flex-wrap">
                  <span className="font-mono text-[10px] text-[#6F6C7A] break-all">
                    Server OAuth Redirect URI:{' '}
                    <strong className="text-[#16161D]">{syncSnap.redirectUri}</strong>
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      void navigator.clipboard?.writeText(syncSnap.redirectUri).catch(() => {});
                      setCopiedUri(true);
                      setTimeout(() => setCopiedUri(false), 1800);
                    }}
                    className="px-2 py-1 rounded-lg bg-[#FAF6F0] border border-[#E5DDD0] text-[10px] font-semibold text-[#16161D] flex items-center gap-1 cursor-pointer"
                  >
                    {copiedUri ? (
                      <Check className="w-3 h-3 text-emerald-600" />
                    ) : (
                      <Copy className="w-3 h-3" />
                    )}
                    {copiedUri ? 'Copied' : 'Copy URI'}
                  </button>
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-3 pt-1">
              <button
                type="button"
                onClick={() => void handleConnectBrowserSession()}
                disabled={connectingServer || ui.isBusy}
                className="px-5 py-3 rounded-xl bg-[#16161D] hover:bg-[#2A2A35] text-[#FAF6F0] text-xs font-semibold shadow-xs flex items-center gap-2.5 transition-colors disabled:opacity-60 cursor-pointer"
              >
                <span className="w-5 h-5 rounded-full bg-white flex items-center justify-center shrink-0">
                  <svg className="w-3.5 h-3.5" viewBox="0 0 48 48" aria-hidden="true">
                    <path
                      fill="#EA4335"
                      d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"
                    />
                    <path
                      fill="#4285F4"
                      d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"
                    />
                    <path
                      fill="#FBBC05"
                      d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"
                    />
                    <path
                      fill="#34A853"
                      d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"
                    />
                  </svg>
                </span>
                <span>{ui.primaryButtonLabel}</span>
              </button>

              {syncSnap.oauthServerConfigured && (
                <button
                  type="button"
                  onClick={() => void handleConnectServerOAuth()}
                  disabled={connectingServer || ui.isBusy}
                  className="px-4 py-3 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] hover:border-[#D9468F] text-[#464451] text-xs font-semibold flex items-center gap-2 transition-colors disabled:opacity-60 cursor-pointer"
                >
                  <ShieldCheck className="w-4 h-4 text-[#D9468F]" />
                  <span>
                    {connectingServer
                      ? 'Starting PKCE OAuth...'
                      : 'Background Server OAuth (Optional)'}
                  </span>
                </button>
              )}
            </div>
          </div>
        ) : (
          <div className="space-y-4">
            {/* Alert Controls Bar (On/Off, Sound, Desktop Notifications, Honest Scope Note) */}
            <div className="p-3.5 rounded-2xl bg-[#FAF6F0] border border-[#E5DDD0] flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() =>
                    gmailStore.updateAlertPrefs({ enabled: !store.alertPrefs.enabled })
                  }
                  className={`px-3 py-1.5 rounded-xl font-semibold inline-flex items-center gap-1.5 border cursor-pointer ${
                    store.alertPrefs.enabled
                      ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                      : 'bg-[#FFFDF9] border-[#E5DDD0] text-[#6F6C7A]'
                  }`}
                >
                  {store.alertPrefs.enabled ? (
                    <Bell className="w-3.5 h-3.5" />
                  ) : (
                    <BellOff className="w-3.5 h-3.5" />
                  )}
                  New-Email Alerts: {store.alertPrefs.enabled ? 'On' : 'Off'}
                </button>

                <button
                  type="button"
                  onClick={() =>
                    gmailStore.updateAlertPrefs({ soundEnabled: !store.alertPrefs.soundEnabled })
                  }
                  className={`px-3 py-1.5 rounded-xl font-semibold inline-flex items-center gap-1.5 border cursor-pointer ${
                    store.alertPrefs.soundEnabled
                      ? 'bg-[#FCECF4] border-[#F2C4DC] text-[#9A1E5B]'
                      : 'bg-[#FFFDF9] border-[#E5DDD0] text-[#6F6C7A]'
                  }`}
                >
                  {store.alertPrefs.soundEnabled ? (
                    <Volume2 className="w-3.5 h-3.5" />
                  ) : (
                    <VolumeX className="w-3.5 h-3.5" />
                  )}
                  Sound: {store.alertPrefs.soundEnabled ? 'On' : 'Off'}
                </button>

                {desktopPermission !== 'unsupported' && (
                  <button
                    type="button"
                    onClick={() => void handleEnableDesktopNotifications()}
                    disabled={desktopPermission === 'granted' || desktopPermission === 'denied'}
                    className={`px-3 py-1.5 rounded-xl font-semibold inline-flex items-center gap-1.5 border cursor-pointer disabled:opacity-75 ${
                      desktopPermission === 'granted'
                        ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                        : 'bg-[#FFFDF9] border-[#E5DDD0] hover:border-[#D9468F] text-[#16161D]'
                    }`}
                  >
                    <Bell className="w-3.5 h-3.5 text-[#D9468F]" />
                    {desktopPermission === 'granted'
                      ? 'Desktop notifications enabled'
                      : desktopPermission === 'denied'
                      ? 'Desktop notifications blocked in browser'
                      : 'Enable desktop notifications'}
                  </button>
                )}
              </div>

              <span className="text-[11px] text-[#6F6C7A]">
                Alerts work while this app is open. For background alerts, use Background Server OAuth.
              </span>
            </div>

            {/* Toolbar: Search + Filters + Refresh + Sync stats */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-1.5 flex-wrap">
                {(['all', 'unread', 'starred', 'important'] as const).map((f) => (
                  <button
                    key={f}
                    type="button"
                    onClick={() => setFilter(f)}
                    className={`px-3 py-1.5 rounded-xl text-xs font-semibold capitalize transition-all cursor-pointer ${
                      filter === f
                        ? 'bg-[#16161D] text-[#FAF6F0]'
                        : 'bg-[#FAF6F0] border border-[#E5DDD0] text-[#464451] hover:border-[#D9468F]'
                    }`}
                  >
                    {f === 'all'
                      ? `Inbox (${store.messages.length})`
                      : f === 'unread'
                      ? `Unread (${store.unreadTotal})`
                      : f}
                  </button>
                ))}
                <span className="px-2.5 py-1 rounded-lg bg-[#FCECF4] text-[#9A1E5B] text-[11px] font-semibold inline-flex items-center gap-1">
                  <Sparkles className="w-3 h-3" />
                  {store.syncedCount} synced to Live Feed
                </span>
                <button
                  type="button"
                  onClick={() =>
                    void gmailStore.loadInbox({
                      filter,
                      q: searchQuery,
                      maxResults: compact ? 8 : 18,
                    })
                  }
                  disabled={store.loadingList}
                  className="px-2.5 py-1.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] hover:border-[#D9468F] text-xs font-semibold text-[#16161D] inline-flex items-center gap-1 cursor-pointer"
                >
                  <RefreshCw className={`w-3 h-3 ${store.loadingList ? 'animate-spin' : ''}`} />
                  Refresh
                </button>
              </div>

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void gmailStore.loadInbox({
                    filter,
                    q: searchQuery,
                    maxResults: compact ? 8 : 18,
                  });
                }}
                className="flex items-center gap-2"
              >
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-[#6F6C7A] absolute left-3 top-2.5" />
                  <input
                    type="search"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Search Gmail metadata..."
                    aria-label="Search Gmail metadata"
                    className="pl-8 pr-3 py-1.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-xs text-[#16161D] focus:outline-none focus:border-[#D9468F] w-52"
                  />
                </div>
                <button
                  type="submit"
                  className="px-3 py-1.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-xs font-semibold text-[#16161D] hover:border-[#D9468F] cursor-pointer"
                >
                  Search
                </button>
              </form>
            </div>

            {/* Honest heuristic caption */}
            <div className="flex items-center justify-between gap-2 text-[11px] text-[#6F6C7A] flex-wrap">
              <span>
                Click any email to open the read-only in-app reader (fetches full body on demand in memory only).
              </span>
              <span className="font-medium">
                Risk badges: Heuristic check, not an antivirus.
              </span>
            </div>

            {/* Recent Inbox List */}
            <div className="rounded-2xl bg-[#FAF6F0] border border-[#E5DDD0] divide-y divide-[#EFE8DC] max-h-[520px] overflow-y-auto">
              {(store.loadingList || store.inboxState === 'loading') && store.messages.length === 0 ? (
                <div className="p-4 space-y-3 animate-pulse">
                  {[1, 2, 3, 4].map((n) => (
                    <div key={n} className="p-3 rounded-xl bg-[#FFFDF9] border border-[#EFE8DC] space-y-2">
                      <div className="h-3.5 bg-[#EFE8DC] rounded w-1/3" />
                      <div className="h-4 bg-[#EFE8DC] rounded w-2/3" />
                      <div className="h-3 bg-[#EFE8DC] rounded w-5/6" />
                    </div>
                  ))}
                </div>
              ) : store.inboxState === 'error' && store.inboxError && store.messages.length === 0 ? (
                <div className="p-8 text-center space-y-3">
                  <ShieldAlert className="w-7 h-7 mx-auto text-rose-600" />
                  <div className="space-y-1">
                    <div className="text-sm font-bold text-[#16161D]">
                      Could not load Gmail inbox
                    </div>
                    <p className="text-xs text-[#464451] max-w-md mx-auto">
                      {store.inboxError.message}
                    </p>
                    <div className="pt-1">
                      <code className="px-2 py-0.5 rounded bg-rose-100 text-rose-900 font-mono text-[10px]">
                        {store.inboxError.httpStatus ? `HTTP ${store.inboxError.httpStatus} · ` : ''}
                        {store.inboxError.reason}
                      </code>
                    </div>
                  </div>
                  <div className="flex items-center justify-center gap-2 pt-1">
                    <button
                      type="button"
                      onClick={() =>
                        void gmailStore.loadInbox({
                          filter,
                          q: searchQuery,
                          maxResults: compact ? 8 : 18,
                        })
                      }
                      className="px-4 py-2 rounded-xl bg-[#16161D] hover:bg-[#2A2A35] text-[#FAF6F0] text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      Retry
                    </button>
                    {store.inboxError.isAuthError && (
                      <button
                        type="button"
                        onClick={() => void handleConnectBrowserSession()}
                        className="px-4 py-2 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] hover:border-[#D9468F] text-xs font-semibold text-[#16161D] cursor-pointer"
                      >
                        Reconnect Gmail
                      </button>
                    )}
                  </div>
                </div>
              ) : store.messages.length === 0 ? (
                <div className="p-10 text-center text-[#6F6C7A] space-y-1.5">
                  <Inbox className="w-7 h-7 mx-auto text-[#C9BFB0]" />
                  <div className="text-sm font-semibold text-[#464451]">
                    {searchQuery.trim() || filter !== 'all' ? 'No emails matched' : 'Inbox is empty'}
                  </div>
                  <p className="text-xs">
                    {searchQuery.trim() || filter !== 'all'
                      ? 'Try clearing your search or switching inbox filters.'
                      : 'Gmail returned 0 messages in your inbox.'}
                  </p>
                </div>
              ) : (
                store.messages.map((msg) => {
                  const riskTone = msg.risk ? getRiskBadgeStyle(msg.risk.riskLevel) : null;
                  const isHighRisk = msg.risk?.riskLevel === 'HIGH';
                  return (
                    <button
                      key={msg.id}
                      type="button"
                      onClick={() => setReaderMessageId(msg.id)}
                      className={`w-full text-left p-4 transition-colors block cursor-pointer ${
                        isHighRisk
                          ? 'bg-rose-50/70 hover:bg-rose-50 border-l-4 border-l-rose-600'
                          : 'hover:bg-[#FFFDF9]'
                      }`}
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div className="min-w-0 flex-1 space-y-1">
                          <div className="flex items-center gap-2 flex-wrap">
                            {msg.isUnread && (
                              <span
                                className="w-2 h-2 rounded-full bg-[#EA4335] shrink-0"
                                title="Unread"
                              />
                            )}
                            <span
                              className={`text-xs truncate max-w-[260px] ${
                                msg.isUnread
                                  ? 'font-bold text-[#16161D]'
                                  : 'font-medium text-[#464451]'
                              }`}
                            >
                              {msg.from}
                            </span>
                            {msg.isStarred && (
                              <Star className="w-3 h-3 text-amber-500 fill-amber-400 shrink-0" />
                            )}
                            {msg.isImportant && (
                              <Flag className="w-3 h-3 text-[#D9468F] shrink-0" />
                            )}
                            {msg.risk && riskTone && (
                              <span
                                className={`px-2 py-0.5 rounded-full text-[10px] font-bold border shrink-0 ${riskTone.bg} ${riskTone.text} ${riskTone.border}`}
                                title="Heuristic check, not an antivirus."
                              >
                                {msg.risk.riskLabel}
                              </span>
                            )}
                          </div>

                          <div
                            className={`text-xs sm:text-sm truncate ${
                              msg.isUnread
                                ? 'font-bold text-[#16161D]'
                                : 'font-semibold text-[#464451]'
                            }`}
                          >
                            {msg.subject}
                          </div>

                          <p className="text-[11px] text-[#6F6C7A] line-clamp-2">{msg.snippet}</p>

                          {isHighRisk && msg.risk && msg.risk.reasons.length > 0 && (
                            <div className="pt-1 flex flex-wrap gap-1.5">
                              {msg.risk.reasons.slice(0, 3).map((r, i) => (
                                <span
                                  key={i}
                                  className="px-2 py-0.5 rounded bg-rose-100 text-rose-900 text-[10px] font-semibold"
                                >
                                  {r.title}
                                </span>
                              ))}
                            </div>
                          )}
                        </div>

                        <div className="text-right shrink-0 space-y-1.5">
                          <div className="text-[10px] font-mono text-[#6F6C7A]">
                            {new Date(msg.internalDateMs).toLocaleString([], {
                              month: 'short',
                              day: 'numeric',
                              hour: '2-digit',
                              minute: '2-digit',
                            })}
                          </div>
                          <span className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-[#FFFDF9] border border-[#E5DDD0] text-[10px] font-semibold text-[#16161D]">
                            <BookOpen className="w-3 h-3 text-[#D9468F]" />
                            Read
                          </span>
                        </div>
                      </div>
                    </button>
                  );
                })
              )}
            </div>

            {/* Load More Paging */}
            {store.nextPageToken && (
              <div className="flex justify-center pt-1">
                <button
                  type="button"
                  disabled={store.loadingMore}
                  onClick={() =>
                    void gmailStore.loadInbox({
                      filter,
                      q: searchQuery,
                      pageToken: store.nextPageToken,
                      append: true,
                      maxResults: compact ? 8 : 18,
                    })
                  }
                  className="px-4 py-2 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] hover:border-[#D9468F] text-xs font-semibold text-[#16161D] inline-flex items-center gap-1.5 disabled:opacity-60 cursor-pointer"
                >
                  <ChevronDown
                    className={`w-3.5 h-3.5 ${store.loadingMore ? 'animate-bounce' : ''}`}
                  />
                  {store.loadingMore ? 'Loading more...' : 'Load more'}
                </button>
              </div>
            )}

            {/* Read-only privacy guarantee reminder */}
            <div className="p-3 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-[11px] text-[#6F6C7A] flex items-center gap-2">
              <Lock className="w-3.5 h-3.5 text-[#B52A70] shrink-0" />
              <span>
                Email content is fetched only when you open an email, kept in memory, and never stored. Least-privilege <code className="font-mono">gmail.readonly</code> active.
              </span>
            </div>
          </div>
        )}
      </div>

      {/* On-Demand In-App Email Reader Modal */}
      {readerMessageId && (
        <EmailReaderModal
          messageId={readerMessageId}
          fallbackSubject={activeReaderFallback?.subject}
          fallbackFrom={activeReaderFallback?.from}
          onClose={() => setReaderMessageId(null)}
          onAskAiAboutEmail={onAskAiAboutEmail}
        />
      )}
    </div>
  );
}
