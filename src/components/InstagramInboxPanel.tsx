'use client';

import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Bell,
  BellOff,
  Bot,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  Eye,
  FlaskConical,
  Info,
  Lock,
  MessageSquare,
  Paperclip,
  RefreshCw,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserCheck,
  UserMinus,
  UserX,
  Volume2,
  VolumeX,
  X,
} from 'lucide-react';
import AppIconBadge from './AppIconBadge.js';
import {
  instagramClientStore,
  useInstagramStore,
  type InstagramConnectionState,
  type InstagramMessageItem,
  type InstagramRetentionDays,
} from '../lib/integrations/instagramClientStore.js';
import {
  redactInstagramMessageForAi,
  type InstagramRiskLevel,
  type InstagramSenderTrustLevel,
} from '../lib/integrations/instagramThreatAnalyzer.js';

interface InstagramInboxPanelProps {
  userUid?: string;
  externalOpenSenderId?: string | null;
  onExternalOpenHandled?: () => void;
  onAlertSynced?: () => void;
  onAskAiAboutMessage?: (payload: {
    id: string;
    title: string;
    body: string;
    sourceAppName: string;
    priority: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  }) => void;
}

type ThreadFilter = 'all' | 'unknown' | 'flagged' | 'trusted' | 'muted';

const STATE_UI: Record<
  InstagramConnectionState,
  { badge: string; tone: string; nextStep: string }
> = {
  connected: {
    badge: 'Connected · Read-Only',
    tone: 'bg-emerald-100 text-emerald-800 border-emerald-200',
    nextStep: 'Receiving Instagram messages in read-only mode. AegisNotify never replies or changes anything on Instagram.',
  },
  disconnected: {
    badge: 'Disconnected',
    tone: 'bg-[#F2ECE2] text-[#464451] border-[#E5DDD0]',
    nextStep: 'Click Connect Instagram to sign in with an Instagram Professional (Business or Creator) account.',
  },
  needs_professional_account: {
    badge: 'Professional Account Needed',
    tone: 'bg-amber-100 text-amber-900 border-amber-300',
    nextStep: 'Meta only allows message reading for Business or Creator accounts. Switch your account to Creator or Business (free in Instagram Settings → Account type and tools), then click Connect Instagram again.',
  },
  missing_permission: {
    badge: 'Permission Missing',
    tone: 'bg-amber-100 text-amber-900 border-amber-300',
    nextStep: 'Message-reading permission was not granted. Click Connect Instagram and approve instagram_business_basic and instagram_business_manage_messages.',
  },
  webhook_not_verified: {
    badge: 'Webhook Needs Verification',
    tone: 'bg-amber-100 text-amber-900 border-amber-300',
    nextStep: 'Verify your Callback URL and Verify Token in Meta Developer Dashboard, subscribe to the "messages" field, and click Re-subscribe.',
  },
  token_expired: {
    badge: 'Token Expired',
    tone: 'bg-rose-100 text-rose-900 border-rose-300',
    nextStep: 'Your 60-day Instagram token expired or was revoked. Click Reconnect Instagram to resume live alerts.',
  },
  error: {
    badge: 'Connection Error',
    tone: 'bg-rose-100 text-rose-900 border-rose-300',
    nextStep: 'Check the status message below, verify your Meta App Dashboard settings, and try again.',
  },
};

const URL_SPLIT_RE = /(https?:\/\/[^\s<>"{}|\\^`[\]]+|(?:bit\.ly|tinyurl\.com|t\.co|cutt\.ly|rb\.gy|rebrand\.ly)\/[^\s<>"{}|\\^`[\]]+)/gi;

function parseMessageParts(text: string): Array<{ type: 'text' | 'link'; value: string; href?: string }> {
  const parts: Array<{ type: 'text' | 'link'; value: string; href?: string }> = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  const re = new RegExp(URL_SPLIT_RE.source, 'gi');
  while ((match = re.exec(text)) !== null) {
    if (match.index > lastIndex) {
      parts.push({ type: 'text', value: text.slice(lastIndex, match.index) });
    }
    const raw = match[0].replace(/[.,!?;:)\]]+$/, '');
    const trailing = match[0].slice(raw.length);
    const href = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
    parts.push({ type: 'link', value: raw, href });
    if (trailing) {
      parts.push({ type: 'text', value: trailing });
    }
    lastIndex = match.index + match[0].length;
  }
  if (lastIndex < text.length) {
    parts.push({ type: 'text', value: text.slice(lastIndex) });
  }
  return parts;
}

function trustBadgeClass(trust: InstagramSenderTrustLevel): string {
  switch (trust) {
    case 'trusted':
      return 'bg-emerald-50 text-emerald-800 border-emerald-200';
    case 'known':
      return 'bg-sky-50 text-sky-800 border-sky-200';
    case 'muted':
      return 'bg-slate-100 text-slate-600 border-slate-300';
    default:
      return 'bg-amber-50 text-amber-900 border-amber-300';
  }
}

function trustBadgeLabel(trust: InstagramSenderTrustLevel): string {
  switch (trust) {
    case 'trusted':
      return 'Trusted';
    case 'known':
      return 'Known';
    case 'muted':
      return 'Muted';
    default:
      return 'Unknown';
  }
}

function riskBadgeClass(risk: InstagramRiskLevel): string {
  switch (risk) {
    case 'HIGH':
      return 'bg-rose-100 text-rose-900 border-rose-300';
    case 'MEDIUM':
      return 'bg-amber-100 text-amber-900 border-amber-300';
    case 'LOW':
      return 'bg-yellow-50 text-yellow-800 border-yellow-200';
    default:
      return 'bg-emerald-50 text-emerald-800 border-emerald-200';
  }
}

export default function InstagramInboxPanel({
  userUid,
  externalOpenSenderId,
  onExternalOpenHandled,
  onAlertSynced,
  onAskAiAboutMessage,
}: InstagramInboxPanelProps) {
  const store = useInstagramStore();
  const [selectedSenderId, setSelectedSenderId] = useState<string | null>(null);
  const [filter, setFilter] = useState<ThreadFilter>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [showSetupDetails, setShowSetupDetails] = useState(false);
  const [showSettingsDrawer, setShowSettingsDrawer] = useState(false);
  const [banner, setBanner] = useState<{ type: 'success' | 'error' | 'info'; text: string } | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [expandedWhyMid, setExpandedWhyMid] = useState<string | null>(null);
  const [confirmLinkModal, setConfirmLinkModal] = useState<{
    href: string;
    host: string;
    riskLevel: InstagramRiskLevel;
    trustLevel: InstagramSenderTrustLevel;
  } | null>(null);
  const [confirmDeleteAll, setConfirmDeleteAll] = useState(false);
  const [confirmAiMessage, setConfirmAiMessage] = useState<InstagramMessageItem | null>(null);

  useEffect(() => {
    void instagramClientStore.refreshAll();
    if (userUid) {
      instagramClientStore.attachFirestoreListenerIfReady(userUid);
    }
  }, [userUid]);

  // Handle deep-link from Live Alerts / Toast click
  useEffect(() => {
    if (externalOpenSenderId) {
      setSelectedSenderId(externalOpenSenderId);
      void instagramClientStore.loadThreadMessages(externalOpenSenderId);
      void instagramClientStore.markThreadRead(externalOpenSenderId);
      onExternalOpenHandled?.();
    }
  }, [externalOpenSenderId, onExternalOpenHandled]);

  // Auto-select first thread if none selected and threads exist
  useEffect(() => {
    if (!selectedSenderId && store.threads.length > 0) {
      const firstId = store.threads[0].senderId;
      setSelectedSenderId(firstId);
      void instagramClientStore.loadThreadMessages(firstId);
    }
  }, [selectedSenderId, store.threads]);

  const handleSelectThread = (senderId: string) => {
    setSelectedSenderId(senderId);
    void instagramClientStore.loadThreadMessages(senderId);
    void instagramClientStore.markThreadRead(senderId);
  };

  const filteredThreads = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return store.threads.filter((t) => {
      if (filter === 'unknown' && t.trustLevel !== 'unknown') return false;
      if (filter === 'flagged' && t.riskLevel !== 'MEDIUM' && t.riskLevel !== 'HIGH') return false;
      if (filter === 'trusted' && t.trustLevel !== 'trusted' && t.trustLevel !== 'known') return false;
      if (filter === 'muted' && t.trustLevel !== 'muted') return false;
      if (q) {
        const hay = `${t.senderDisplayName || ''} ${t.senderUsername || ''} ${t.senderId} ${t.lastMessagePreview}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [store.threads, filter, searchQuery]);

  const activeThread = useMemo(
    () => store.threads.find((t) => t.senderId === selectedSenderId) || null,
    [store.threads, selectedSenderId]
  );

  const activeMessages = selectedSenderId ? store.messagesBySender[selectedSenderId] || [] : [];

  const copyText = (field: string, text: string) => {
    try {
      navigator.clipboard?.writeText(text);
      setCopiedField(field);
      setTimeout(() => setCopiedField(null), 1800);
    } catch {
      // ignore
    }
  };

  const handleConnectInstagram = async () => {
    setBusyAction('connect');
    setBanner(null);
    const res = await instagramClientStore.startOAuthConnect();
    setBusyAction(null);
    if (res.ok && res.authorizeUrl) {
      window.location.href = res.authorizeUrl;
      return;
    }
    setBanner({
      type: 'error',
      text:
        res.message ||
        'Instagram OAuth needs INSTAGRAM_APP_ID, INSTAGRAM_APP_SECRET, and INSTAGRAM_WEBHOOK_VERIFY_TOKEN in AI Studio Secrets.',
    });
    setShowSetupDetails(true);
  };

  const handleTestWebhook = async () => {
    setBusyAction('test_webhook');
    const res = await instagramClientStore.testWebhook();
    setBusyAction(null);
    setBanner({
      type: res.ok ? 'success' : 'info',
      text: res.message,
    });
  };

  const handleResubscribe = async () => {
    setBusyAction('resubscribe');
    const res = await instagramClientStore.resubscribe();
    setBusyAction(null);
    setBanner({
      type: res.ok ? 'success' : 'error',
      text: res.message,
    });
  };

  const handleDisconnect = async () => {
    setBusyAction('disconnect');
    const res = await instagramClientStore.disconnect();
    setBusyAction(null);
    setBanner({
      type: res.ok ? 'info' : 'error',
      text: res.message,
    });
  };

  const handleSimulate = async (sampleId: 'a' | 'b' | 'c' | 'd' | 'e') => {
    setBusyAction(`sim_${sampleId}`);
    setBanner(null);
    const res = await instagramClientStore.triggerSimulation(sampleId);
    setBusyAction(null);
    if (res.ok && res.senderId) {
      setSelectedSenderId(res.senderId);
      setFilter('all');
      onAlertSynced?.();
      setBanner({
        type: 'success',
        text: `${res.message} Open the conversation below or check Live Alerts.`,
      });
    } else {
      setBanner({ type: 'error', text: res.message });
    }
  };

  const handleTrustChange = async (
    senderId: string,
    trustLevel: 'trusted' | 'muted' | 'unknown'
  ) => {
    setBusyAction(`trust_${senderId}_${trustLevel}`);
    const res = await instagramClientStore.setSenderTrust(senderId, trustLevel);
    setBusyAction(null);
    setBanner({ type: res.ok ? 'success' : 'error', text: res.message });
  };

  const handleDeleteAll = async () => {
    setBusyAction('delete_all');
    const res = await instagramClientStore.deleteAllMessages();
    setBusyAction(null);
    setConfirmDeleteAll(false);
    setSelectedSenderId(null);
    setBanner({ type: res.ok ? 'info' : 'error', text: res.message });
  };

  const currentState: InstagramConnectionState = store.status?.state || 'disconnected';
  const stateUi = STATE_UI[currentState] || STATE_UI.disconnected;

  return (
    <div className="space-y-5">
      {/* Status Banner Feedback */}
      {banner && (
        <div
          className={`rounded-2xl border px-4 py-3 text-xs flex items-start justify-between gap-3 ${
            banner.type === 'error'
              ? 'bg-rose-50 border-rose-300 text-rose-900'
              : banner.type === 'success'
              ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
              : 'bg-[#FAF6F0] border-[#E5DDD0] text-[#464451]'
          }`}
        >
          <span className="leading-relaxed">{banner.text}</span>
          <button
            type="button"
            onClick={() => setBanner(null)}
            className="p-0.5 rounded hover:bg-black/5 cursor-pointer shrink-0"
            aria-label="Dismiss message"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Top Row: Single-Source-of-Truth Connection Card + Daily/Weekly Summary Card */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <div className="xl:col-span-2 rounded-3xl bg-[#FFFDF9] border border-[#E5DDD0] p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="flex items-center gap-3 min-w-0">
              <AppIconBadge appId="instagram" size="lg" />
              <div className="min-w-0">
                <div className="flex items-center gap-2 flex-wrap">
                  <h2 className="text-base font-display font-bold text-[#16161D]">
                    Instagram Read-Only Messaging
                  </h2>
                  <span
                    className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold border ${stateUi.tone}`}
                  >
                    {stateUi.badge}
                  </span>
                </div>
                <p className="text-xs text-[#6F6C7A] mt-0.5">
                  {store.status?.account?.username
                    ? `Connected as @${store.status.account.username} (${store.status.account.accountType || 'Professional'})`
                    : store.status?.stateMessage || stateUi.nextStep}
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2 flex-wrap">
              <button
                type="button"
                onClick={() => void handleConnectInstagram()}
                disabled={busyAction === 'connect'}
                className="px-3.5 py-2 rounded-xl bg-gradient-to-r from-[#D9468F] to-[#E4405F] hover:opacity-95 text-white text-xs font-semibold flex items-center gap-1.5 cursor-pointer disabled:opacity-60"
              >
                <Lock className="w-3.5 h-3.5" />
                {busyAction === 'connect'
                  ? 'Opening Instagram...'
                  : currentState === 'token_expired'
                  ? 'Reconnect Instagram'
                  : currentState === 'connected'
                  ? 'Switch Account'
                  : 'Connect Instagram'}
              </button>

              {(currentState === 'connected' || currentState === 'webhook_not_verified') && (
                <button
                  type="button"
                  onClick={() => void handleResubscribe()}
                  disabled={busyAction === 'resubscribe'}
                  className="px-3 py-2 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] hover:border-[#D9468F] text-xs font-semibold text-[#16161D] flex items-center gap-1.5 cursor-pointer"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${busyAction === 'resubscribe' ? 'animate-spin' : ''}`} />
                  Re-subscribe
                </button>
              )}

              <button
                type="button"
                onClick={() => void handleTestWebhook()}
                disabled={busyAction === 'test_webhook'}
                className="px-3 py-2 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] hover:border-[#D9468F] text-xs font-semibold text-[#16161D] cursor-pointer"
              >
                {busyAction === 'test_webhook' ? 'Testing...' : 'Test webhook'}
              </button>

              {currentState !== 'disconnected' && (
                <button
                  type="button"
                  onClick={() => void handleDisconnect()}
                  disabled={busyAction === 'disconnect'}
                  className="px-3 py-2 rounded-xl bg-rose-50 border border-rose-200 hover:bg-rose-100 text-xs font-semibold text-rose-800 cursor-pointer"
                >
                  Disconnect
                </button>
              )}
            </div>
          </div>

          {/* Plain-English Next Step & Missing Env Var Alert */}
          <div className="rounded-2xl bg-[#FAF6F0] border border-[#EFE8DC] p-3.5 text-xs text-[#464451] space-y-2">
            <div className="flex items-start justify-between gap-2">
              <div className="space-y-1">
                <div className="font-semibold text-[#16161D]">Status & Next Step</div>
                <p className="leading-relaxed">{store.status?.stateMessage || stateUi.nextStep}</p>
              </div>
              <button
                type="button"
                onClick={() => setShowSetupDetails((v) => !v)}
                className="text-[11px] font-semibold text-[#9A1E5B] hover:underline shrink-0 cursor-pointer"
              >
                {showSetupDetails ? 'Hide Meta setup URLs' : 'Show Meta setup URLs'}
              </button>
            </div>

            {store.status && !store.status.envConfigured && (
              <div className="rounded-xl bg-amber-50 border border-amber-200 px-3 py-2 text-[11px] text-amber-950">
                <strong>Waiting for Meta secrets:</strong> Set{' '}
                <code className="font-mono-tech">{store.status.missingEnvVars.join(', ')}</code> in
                AI Studio Secrets to enable real Instagram OAuth & webhooks. Meanwhile, you can test
                notifications, threat detection, and the inbox using the 5 TEST buttons below.
              </div>
            )}

            {showSetupDetails && store.status && (
              <div className="pt-2 border-t border-[#E5DDD0] space-y-2 text-[11px]">
                <div className="flex items-center justify-between gap-2 bg-[#FFFDF9] px-3 py-2 rounded-xl border border-[#E5DDD0]">
                  <div className="min-w-0">
                    <div className="text-[10px] font-bold uppercase text-[#6F6C7A]">
                      Webhook Callback URL
                    </div>
                    <div className="font-mono-tech text-[#16161D] truncate">
                      {store.status.webhookCallbackUrl}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => copyText('webhook', store.status!.webhookCallbackUrl)}
                    className="px-2 py-1 rounded-lg bg-[#FAF6F0] border border-[#E5DDD0] text-[11px] font-semibold flex items-center gap-1 cursor-pointer shrink-0"
                  >
                    {copiedField === 'webhook' ? <Check className="w-3 h-3 text-emerald-600" /> : <Copy className="w-3 h-3" />}
                    Copy
                  </button>
                </div>

                <div className="flex items-center justify-between gap-2 bg-[#FFFDF9] px-3 py-2 rounded-xl border border-[#E5DDD0]">
                  <div className="min-w-0">
                    <div className="text-[10px] font-bold uppercase text-[#6F6C7A]">
                      OAuth Redirect URI
                    </div>
                    <div className="font-mono-tech text-[#16161D] truncate">
                      {store.status.oauthRedirectUri}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => copyText('oauth', store.status!.oauthRedirectUri)}
                    className="px-2 py-1 rounded-lg bg-[#FAF6F0] border border-[#E5DDD0] text-[11px] font-semibold flex items-center gap-1 cursor-pointer shrink-0"
                  >
                    {copiedField === 'oauth' ? <Check className="w-3 h-3 text-emerald-600" /> : <Copy className="w-3 h-3" />}
                    Copy
                  </button>
                </div>

                <div className="text-[#6F6C7A]">
                  Read-only scopes requested:{' '}
                  <code className="font-mono-tech text-[#16161D]">
                    {store.status.requestedScopes.join(', ')}
                  </code>
                </div>
              </div>
            )}
          </div>

          {/* Notification Controls Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2.5 pt-1 border-t border-[#EFE8DC]">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => void instagramClientStore.enableDesktopNotifications()}
                className={`px-3 py-1.5 rounded-xl text-xs font-semibold border flex items-center gap-1.5 cursor-pointer ${
                  store.desktopPermission === 'granted'
                    ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                    : 'bg-[#FFFDF9] border-[#E5DDD0] hover:border-[#D9468F] text-[#16161D]'
                }`}
              >
                <Bell className="w-3.5 h-3.5" />
                {store.desktopPermission === 'granted'
                  ? 'Desktop notifications enabled'
                  : store.desktopPermission === 'denied'
                  ? 'Desktop notifications blocked in browser'
                  : 'Enable desktop notifications'}
              </button>

              <button
                type="button"
                onClick={() => instagramClientStore.setAlertsEnabled(!store.alertsEnabled)}
                className={`px-3 py-1.5 rounded-xl text-xs font-semibold border flex items-center gap-1.5 cursor-pointer ${
                  store.alertsEnabled
                    ? 'bg-[#FCECF4] border-[#F2C4DC] text-[#9A1E5B]'
                    : 'bg-[#FAF6F0] border-[#E5DDD0] text-[#6F6C7A]'
                }`}
              >
                {store.alertsEnabled ? <Bell className="w-3.5 h-3.5" /> : <BellOff className="w-3.5 h-3.5" />}
                {store.alertsEnabled ? 'Alerts: On' : 'Alerts: Off'}
              </button>

              <button
                type="button"
                onClick={() => instagramClientStore.setSoundEnabled(!store.soundEnabled)}
                className={`px-3 py-1.5 rounded-xl text-xs font-semibold border flex items-center gap-1.5 cursor-pointer ${
                  store.soundEnabled
                    ? 'bg-[#FAF6F0] border-[#D9468F] text-[#9A1E5B]'
                    : 'bg-[#FAF6F0] border-[#E5DDD0] text-[#6F6C7A]'
                }`}
              >
                {store.soundEnabled ? <Volume2 className="w-3.5 h-3.5" /> : <VolumeX className="w-3.5 h-3.5" />}
                {store.soundEnabled ? 'Sound: On' : 'Sound: Off'}
              </button>
            </div>

            <button
              type="button"
              onClick={() => setShowSettingsDrawer((v) => !v)}
              className="px-3 py-1.5 rounded-xl bg-[#16161D] hover:bg-[#2A2A35] text-[#FAF6F0] text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
            >
              <Settings className="w-3.5 h-3.5" />
              {showSettingsDrawer ? 'Hide Threat & Retention Settings' : 'Threat & Retention Settings'}
            </button>
          </div>

          <p className="text-[11px] text-[#6F6C7A] leading-relaxed">
            Alerts appear while this app is open. Messages are received in the background and will be waiting here when you open the app.
          </p>
        </div>

        {/* Daily / Weekly Threat Summary Card (Counts ONLY — zero message text) */}
        <div className="rounded-3xl bg-[#FFFDF9] border border-[#E5DDD0] p-5 flex flex-col justify-between gap-3">
          <div>
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-[#D9468F]" />
                <h3 className="text-sm font-display font-bold text-[#16161D]">
                  Unknown-Sender Summary
                </h3>
              </div>
              <span className="text-[10px] font-mono-tech text-[#6F6C7A]">Counts only</span>
            </div>
            <p className="text-[11px] text-[#6F6C7A] mt-0.5">
              Privacy-safe totals (no message text stored in stats).
            </p>
          </div>

          <div className="grid grid-cols-2 gap-2.5 text-xs">
            <div className="rounded-2xl bg-[#FAF6F0] border border-[#EFE8DC] p-3">
              <div className="text-[10px] font-bold uppercase text-[#6F6C7A]">Last 24 hours</div>
              <div className="mt-1.5 space-y-0.5">
                <div className="flex justify-between">
                  <span className="text-[#464451]">Unknown senders</span>
                  <span className="font-bold text-[#16161D]">{store.summary.last24h.unknownSenders}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-amber-800">Medium flagged</span>
                  <span className="font-bold text-amber-800">{store.summary.last24h.flaggedMedium}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-rose-800">High flagged</span>
                  <span className="font-bold text-rose-800">{store.summary.last24h.flaggedHigh}</span>
                </div>
              </div>
            </div>

            <div className="rounded-2xl bg-[#FAF6F0] border border-[#EFE8DC] p-3">
              <div className="text-[10px] font-bold uppercase text-[#6F6C7A]">Last 7 days</div>
              <div className="mt-1.5 space-y-0.5">
                <div className="flex justify-between">
                  <span className="text-[#464451]">Unknown senders</span>
                  <span className="font-bold text-[#16161D]">{store.summary.last7d.unknownSenders}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-amber-800">Medium flagged</span>
                  <span className="font-bold text-amber-800">{store.summary.last7d.flaggedMedium}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-rose-800">High flagged</span>
                  <span className="font-bold text-rose-800">{store.summary.last7d.flaggedHigh}</span>
                </div>
              </div>
            </div>
          </div>

          {store.summary.topReasons.length > 0 ? (
            <div className="space-y-1">
              <div className="text-[10px] font-bold uppercase text-[#6F6C7A]">Top warning signals</div>
              {store.summary.topReasons.slice(0, 2).map((item, idx) => (
                <div
                  key={idx}
                  className="text-[11px] text-[#464451] flex items-center justify-between gap-2 bg-[#FAF6F0] px-2.5 py-1 rounded-lg"
                >
                  <span className="truncate">{item.reason}</span>
                  <span className="font-mono-tech font-bold text-[#16161D] shrink-0">{item.count}</span>
                </div>
              ))}
            </div>
          ) : (
            <div className="text-[11px] text-[#6F6C7A] bg-[#FAF6F0] rounded-xl px-3 py-2">
              No warning triggers recorded yet. Try the TEST simulator below to verify threat alerts.
            </div>
          )}

          <div className="text-[10px] text-[#6F6C7A]">Heuristic check, not an antivirus.</div>
        </div>
      </div>

      {/* Collapsible Threat Detection, Retention & Sender Trust List Settings */}
      {showSettingsDrawer && (
        <div className="rounded-3xl bg-[#FFFDF9] border border-[#E5DDD0] p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-display font-bold text-[#16161D] flex items-center gap-2">
              <Shield className="w-4 h-4 text-[#D9468F]" />
              Threat Detection, Retention & Sender Trust List
            </h3>
            <button
              type="button"
              onClick={() => setConfirmDeleteAll(true)}
              className="px-3 py-1.5 rounded-xl bg-rose-50 border border-rose-200 hover:bg-rose-100 text-rose-800 text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Delete all Instagram messages
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
            <label className="rounded-2xl bg-[#FAF6F0] border border-[#EFE8DC] p-3.5 flex items-center justify-between gap-3 cursor-pointer">
              <div>
                <div className="font-semibold text-[#16161D]">Threat detection</div>
                <div className="text-[11px] text-[#6F6C7A]">Score unknown senders, links, scams & OTP requests</div>
              </div>
              <input
                type="checkbox"
                checked={store.settings.threatDetectionEnabled}
                onChange={(e) =>
                  void instagramClientStore.updateSettings({
                    threatDetectionEnabled: e.target.checked,
                  })
                }
                className="w-4 h-4 accent-[#D9468F]"
              />
            </label>

            <label className="rounded-2xl bg-[#FAF6F0] border border-[#EFE8DC] p-3.5 flex items-center justify-between gap-3 cursor-pointer">
              <div>
                <div className="font-semibold text-[#16161D]">Alert on unknown senders</div>
                <div className="text-[11px] text-[#6F6C7A]">Show live feed & toast alerts for first-time senders</div>
              </div>
              <input
                type="checkbox"
                checked={store.settings.alertOnUnknownSenders}
                onChange={(e) =>
                  void instagramClientStore.updateSettings({
                    alertOnUnknownSenders: e.target.checked,
                  })
                }
                className="w-4 h-4 accent-[#D9468F]"
              />
            </label>

            <div className="rounded-2xl bg-[#FAF6F0] border border-[#EFE8DC] p-3.5 space-y-2">
              <div className="font-semibold text-[#16161D]">Sensitivity & Auto-expiry</div>
              <div className="flex items-center gap-2">
                {(['normal', 'strict'] as const).map((mode) => (
                  <button
                    key={mode}
                    type="button"
                    onClick={() => void instagramClientStore.updateSettings({ sensitivity: mode })}
                    className={`flex-1 py-1 px-2 rounded-lg text-[11px] font-semibold border cursor-pointer capitalize ${
                      store.settings.sensitivity === mode
                        ? 'bg-[#16161D] text-[#FAF6F0] border-[#16161D]'
                        : 'bg-[#FFFDF9] text-[#464451] border-[#E5DDD0]'
                    }`}
                  >
                    {mode}
                  </button>
                ))}
              </div>
              <div className="flex items-center gap-1.5 pt-1">
                <span className="text-[11px] text-[#6F6C7A]">Keep messages:</span>
                {([1, 7, 30] as InstagramRetentionDays[]).map((days) => (
                  <button
                    key={days}
                    type="button"
                    onClick={() => void instagramClientStore.updateSettings({ retentionDays: days })}
                    className={`px-2 py-0.5 rounded-lg text-[11px] font-semibold border cursor-pointer ${
                      store.settings.retentionDays === days
                        ? 'bg-[#D9468F] text-white border-[#D9468F]'
                        : 'bg-[#FFFDF9] text-[#464451] border-[#E5DDD0]'
                    }`}
                  >
                    {days}d
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* Sender Trust List */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <div className="text-xs font-bold text-[#16161D]">
                Sender Trust List ({store.senders.length})
              </div>
              <span className="text-[11px] text-[#6F6C7A]">
                This only changes AegisNotify, not your Instagram account.
              </span>
            </div>
            {store.senders.length === 0 ? (
              <div className="text-xs text-[#6F6C7A] bg-[#FAF6F0] rounded-xl p-3">
                No Instagram senders tracked yet.
              </div>
            ) : (
              <div className="divide-y divide-[#EFE8DC] rounded-2xl border border-[#E5DDD0] overflow-hidden bg-[#FFFDF9]">
                {store.senders.map((s) => (
                  <div
                    key={s.senderId}
                    className="px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="font-semibold text-[#16161D] flex items-center gap-1.5 flex-wrap">
                        <span>{s.displayName || (s.username ? `@${s.username}` : s.senderId)}</span>
                        {s.username && s.displayName && (
                          <span className="text-[#6F6C7A] font-normal">@{s.username}</span>
                        )}
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${trustBadgeClass(s.trustLevel)}`}
                        >
                          {trustBadgeLabel(s.trustLevel)}
                        </span>
                      </div>
                      <div className="text-[11px] text-[#6F6C7A]">
                        {s.messageCount} message{s.messageCount === 1 ? '' : 's'} · Last risk: {s.lastRiskLevel}
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => void handleTrustChange(s.senderId, 'trusted')}
                        className="px-2 py-1 rounded-lg bg-emerald-50 border border-emerald-200 text-emerald-800 text-[11px] font-semibold cursor-pointer"
                      >
                        Trusted
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleTrustChange(s.senderId, 'muted')}
                        className="px-2 py-1 rounded-lg bg-slate-100 border border-slate-300 text-slate-700 text-[11px] font-semibold cursor-pointer"
                      >
                        Mute
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleTrustChange(s.senderId, 'unknown')}
                        className="px-2 py-1 rounded-lg bg-amber-50 border border-amber-200 text-amber-900 text-[11px] font-semibold cursor-pointer"
                      >
                        Unknown
                      </button>
                      <button
                        type="button"
                        onClick={() => void instagramClientStore.removeSender(s.senderId)}
                        className="p-1.5 rounded-lg text-rose-700 hover:bg-rose-50 cursor-pointer"
                        aria-label="Remove sender record"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Server-Side TEST Event Simulator (5 Required Samples a–e) */}
      <div className="rounded-3xl bg-[#FFFDF9] border border-[#E5DDD0] p-4 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <FlaskConical className="w-4 h-4 text-[#D9468F]" />
            <span className="text-xs font-bold text-[#16161D]">
              Send test event (Server-Side Simulator)
            </span>
            <span className="px-2 py-0.5 rounded-full bg-[#FCECF4] text-[#9A1E5B] text-[10px] font-bold">
              TEST · Safe .invalid links
            </span>
          </div>
          <span className="text-[11px] text-[#6F6C7A]">
            Tests the real ingestion, encryption, threat scoring, alert feed & inbox viewer end-to-end.
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2">
          {(
            [
              { id: 'a', title: 'A · Trusted Normal', sub: 'No warning signs' },
              { id: 'b', title: 'B · Unknown + Short Link', sub: 'Medium Risk' },
              { id: 'c', title: 'C · Fake IG Support', sub: 'High Risk phishing' },
              { id: 'd', title: 'D · 6-Digit OTP Scam', sub: 'High Risk OTP' },
              { id: 'e', title: 'E · Sextortion Threat', sub: 'High Risk + guidance' },
            ] as const
          ).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => void handleSimulate(item.id)}
              disabled={busyAction === `sim_${item.id}`}
              className="rounded-2xl bg-[#FAF6F0] hover:bg-[#FCECF4] border border-[#E5DDD0] hover:border-[#D9468F] px-3 py-2 text-left transition-colors cursor-pointer disabled:opacity-60"
            >
              <div className="text-[11px] font-bold text-[#16161D]">
                {busyAction === `sim_${item.id}` ? 'Sending TEST...' : item.title}
              </div>
              <div className="text-[10px] text-[#6F6C7A]">{item.sub}</div>
            </button>
          ))}
        </div>
      </div>

      {/* Main Two-Pane Read-Only Instagram Inbox */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Left Pane: Conversation List */}
        <div className="lg:col-span-4 rounded-3xl bg-[#FFFDF9] border border-[#E5DDD0] overflow-hidden flex flex-col min-h-[460px]">
          <div className="p-3.5 border-b border-[#EFE8DC] space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-display font-bold text-[#16161D] flex items-center gap-2">
                <MessageSquare className="w-4 h-4 text-[#D9468F]" />
                Instagram Conversations
              </h3>
              <button
                type="button"
                onClick={() => void instagramClientStore.refreshAll()}
                className="p-1.5 rounded-lg bg-[#FAF6F0] border border-[#E5DDD0] text-[#464451] hover:border-[#D9468F] cursor-pointer"
                aria-label="Refresh Instagram inbox"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${store.loading ? 'animate-spin' : ''}`} />
              </button>
            </div>

            <div className="relative">
              <Search className="w-3.5 h-3.5 text-[#6F6C7A] absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search sender or message..."
                className="w-full pl-8 pr-3 py-1.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-xs text-[#16161D] focus:outline-none focus:border-[#D9468F]"
              />
            </div>

            {/* Filter Chips: All | Unknown | Flagged | Trusted | Muted */}
            <div className="flex items-center gap-1.5 flex-wrap">
              {(
                [
                  { id: 'all', label: 'All' },
                  { id: 'unknown', label: 'Unknown' },
                  { id: 'flagged', label: 'Flagged' },
                  { id: 'trusted', label: 'Trusted' },
                  { id: 'muted', label: 'Muted' },
                ] as const
              ).map((chip) => (
                <button
                  key={chip.id}
                  type="button"
                  onClick={() => setFilter(chip.id)}
                  className={`px-2.5 py-1 rounded-full text-[11px] font-semibold border cursor-pointer transition-colors ${
                    filter === chip.id
                      ? 'bg-[#16161D] text-[#FAF6F0] border-[#16161D]'
                      : 'bg-[#FAF6F0] text-[#464451] border-[#E5DDD0] hover:border-[#D9468F]'
                  }`}
                >
                  {chip.label}
                </button>
              ))}
            </div>
          </div>

          {/* Threads List */}
          <div className="flex-1 overflow-y-auto divide-y divide-[#EFE8DC]">
            {store.loading && store.threads.length === 0 ? (
              <div className="p-8 text-center text-xs text-[#6F6C7A]">
                Loading Instagram conversations...
              </div>
            ) : store.error ? (
              <div className="p-6 text-center text-xs text-rose-800 space-y-2">
                <div>{store.error}</div>
                <button
                  type="button"
                  onClick={() => void instagramClientStore.refreshAll()}
                  className="px-3 py-1.5 rounded-xl bg-[#16161D] text-[#FAF6F0] text-xs font-semibold cursor-pointer"
                >
                  Retry
                </button>
              </div>
            ) : filteredThreads.length === 0 ? (
              <div className="p-8 text-center space-y-2">
                <MessageSquare className="w-7 h-7 text-[#C8BEAE] mx-auto" />
                <div className="text-xs font-semibold text-[#16161D]">
                  {store.threads.length === 0
                    ? 'No Instagram messages yet'
                    : 'No conversations match this filter'}
                </div>
                <p className="text-[11px] text-[#6F6C7A] leading-relaxed">
                  {store.threads.length === 0
                    ? 'Connect your Instagram Professional account or click one of the TEST sample buttons above to see messages appear live.'
                    : 'Try switching back to the "All" filter chip.'}
                </p>
              </div>
            ) : (
              filteredThreads.map((thread) => {
                const isSelected = thread.senderId === selectedSenderId;
                const isHigh = thread.riskLevel === 'HIGH';
                return (
                  <button
                    key={thread.senderId}
                    type="button"
                    onClick={() => handleSelectThread(thread.senderId)}
                    className={`w-full text-left p-3.5 transition-colors cursor-pointer space-y-1.5 ${
                      isSelected
                        ? 'bg-[#FCECF4]/70 border-l-4 border-l-[#D9468F]'
                        : isHigh
                        ? 'bg-rose-50/50 hover:bg-rose-50 border-l-4 border-l-rose-500'
                        : 'hover:bg-[#FAF6F0]'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="text-xs font-bold text-[#16161D] truncate flex items-center gap-1.5">
                          <span className="truncate">
                            {thread.senderDisplayName ||
                              (thread.senderUsername
                                ? `@${thread.senderUsername}`
                                : `IG User ${thread.senderId.slice(-6)}`)}
                          </span>
                          {thread.hasTestMessages && (
                            <span className="px-1.5 py-0.2 rounded bg-[#FCECF4] text-[#9A1E5B] text-[9px] font-bold shrink-0">
                              TEST
                            </span>
                          )}
                        </div>
                        {thread.senderUsername && thread.senderDisplayName && (
                          <div className="text-[10px] text-[#6F6C7A] truncate">
                            @{thread.senderUsername}
                          </div>
                        )}
                      </div>

                      <div className="flex items-center gap-1.5 shrink-0">
                        {thread.unreadCount > 0 && (
                          <span className="px-1.5 py-0.5 rounded-full bg-[#D9468F] text-white text-[10px] font-bold">
                            {thread.unreadCount}
                          </span>
                        )}
                        <span className="text-[10px] font-mono-tech text-[#6F6C7A]">
                          {new Date(thread.lastMessageAt).toLocaleTimeString([], {
                            hour: '2-digit',
                            minute: '2-digit',
                          })}
                        </span>
                      </div>
                    </div>

                    <p className="text-[11px] text-[#464451] line-clamp-2 leading-snug">
                      {thread.lastMessagePreview}
                    </p>

                    <div className="flex items-center gap-1.5 flex-wrap">
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${trustBadgeClass(thread.trustLevel)}`}
                      >
                        {trustBadgeLabel(thread.trustLevel)}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${riskBadgeClass(thread.riskLevel)}`}
                      >
                        {thread.riskLabel}
                      </span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Right Pane: Read-Only Message Thread Viewer */}
        <div className="lg:col-span-8 rounded-3xl bg-[#FFFDF9] border border-[#E5DDD0] overflow-hidden flex flex-col min-h-[460px]">
          {!activeThread ? (
            <div className="flex-1 flex flex-col items-center justify-center p-10 text-center space-y-2">
              <Eye className="w-8 h-8 text-[#C8BEAE]" />
              <div className="text-sm font-bold text-[#16161D]">Select a conversation to read</div>
              <p className="text-xs text-[#6F6C7A] max-w-sm">
                Messages render as plain text only. Remote images and attachments are never auto-loaded,
                and links ask for confirmation before opening.
              </p>
            </div>
          ) : (
            <>
              {/* Thread Header with One-Click App-Only Trust Controls */}
              <div className="p-4 border-b border-[#EFE8DC] bg-[#FAF6F0]/70 space-y-2.5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <h3 className="text-sm font-display font-bold text-[#16161D]">
                        {activeThread.senderDisplayName ||
                          (activeThread.senderUsername
                            ? `@${activeThread.senderUsername}`
                            : activeThread.senderId)}
                      </h3>
                      {activeThread.senderUsername && (
                        <span className="text-xs text-[#6F6C7A]">@{activeThread.senderUsername}</span>
                      )}
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${trustBadgeClass(activeThread.trustLevel)}`}
                      >
                        {trustBadgeLabel(activeThread.trustLevel)}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${riskBadgeClass(activeThread.riskLevel)}`}
                      >
                        {activeThread.riskLabel}
                      </span>
                    </div>
                    <p className="text-[11px] text-[#6F6C7A] mt-0.5">
                      This only changes AegisNotify, not your Instagram account.
                    </p>
                  </div>

                  <div className="flex items-center gap-1.5 flex-wrap">
                    <button
                      type="button"
                      onClick={() => void handleTrustChange(activeThread.senderId, 'trusted')}
                      className={`px-2.5 py-1.5 rounded-xl text-xs font-semibold border flex items-center gap-1 cursor-pointer ${
                        activeThread.trustLevel === 'trusted'
                          ? 'bg-emerald-600 text-white border-emerald-600'
                          : 'bg-[#FFFDF9] border-[#E5DDD0] text-[#16161D] hover:border-emerald-500'
                      }`}
                    >
                      <UserCheck className="w-3.5 h-3.5" />
                      Trusted
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleTrustChange(activeThread.senderId, 'muted')}
                      className={`px-2.5 py-1.5 rounded-xl text-xs font-semibold border flex items-center gap-1 cursor-pointer ${
                        activeThread.trustLevel === 'muted'
                          ? 'bg-slate-700 text-white border-slate-700'
                          : 'bg-[#FFFDF9] border-[#E5DDD0] text-[#16161D] hover:border-slate-500'
                      }`}
                    >
                      <UserMinus className="w-3.5 h-3.5" />
                      Mute
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleTrustChange(activeThread.senderId, 'unknown')}
                      className={`px-2.5 py-1.5 rounded-xl text-xs font-semibold border flex items-center gap-1 cursor-pointer ${
                        activeThread.trustLevel === 'unknown'
                          ? 'bg-amber-600 text-white border-amber-600'
                          : 'bg-[#FFFDF9] border-[#E5DDD0] text-[#16161D] hover:border-amber-500'
                      }`}
                    >
                      <UserX className="w-3.5 h-3.5" />
                      Unknown
                    </button>
                  </div>
                </div>
              </div>

              {/* Chronological Messages List (Plain-Text Only, Zero Compose Box) */}
              <div className="flex-1 overflow-y-auto p-4 space-y-4">
                {store.loadingMessages && activeMessages.length === 0 ? (
                  <div className="text-xs text-[#6F6C7A] text-center py-8">
                    Decrypting messages for viewing...
                  </div>
                ) : activeMessages.length === 0 ? (
                  <div className="text-xs text-[#6F6C7A] text-center py-8">
                    No stored messages in this conversation.
                  </div>
                ) : (
                  activeMessages.map((msg) => {
                    const isHigh = msg.riskLevel === 'HIGH';
                    const isMedium = msg.riskLevel === 'MEDIUM';
                    const isExpanded = expandedWhyMid === msg.mid || isHigh || isMedium;
                    const parts = parseMessageParts(msg.text || '');

                    return (
                      <div
                        key={msg.mid}
                        className={`rounded-2xl border p-4 space-y-3 ${
                          isHigh
                            ? 'bg-rose-50/75 border-rose-300'
                            : isMedium
                            ? 'bg-amber-50/60 border-amber-300'
                            : 'bg-[#FAF6F0] border-[#E5DDD0]'
                        }`}
                      >
                        {/* Message Header */}
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-1.5 flex-wrap">
                            {msg.isTest && (
                              <span className="px-2 py-0.5 rounded-full bg-[#FCECF4] text-[#9A1E5B] text-[10px] font-bold">
                                TEST
                              </span>
                            )}
                            {msg.isStoryReply && (
                              <span className="px-2 py-0.5 rounded-full bg-purple-100 text-purple-800 text-[10px] font-bold">
                                Story Reply
                              </span>
                            )}
                            {msg.isReaction && (
                              <span className="px-2 py-0.5 rounded-full bg-pink-100 text-pink-800 text-[10px] font-bold">
                                Reaction
                              </span>
                            )}
                            <span
                              className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${riskBadgeClass(msg.riskLevel)}`}
                            >
                              {msg.riskLabel} ({msg.riskScore}/100)
                            </span>
                          </div>
                          <span className="text-[11px] font-mono-tech text-[#6F6C7A]">
                            {new Date(msg.timestampMs).toLocaleString()}
                          </span>
                        </div>

                        {/* Plain-text Body with Safe Link Confirmation Triggers */}
                        <div className="text-sm text-[#16161D] leading-relaxed whitespace-pre-wrap break-words">
                          {parts.map((part, idx) =>
                            part.type === 'link' && part.href ? (
                              <button
                                key={idx}
                                type="button"
                                onClick={() => {
                                  let host = part.href!;
                                  try {
                                    host = new URL(part.href!).hostname;
                                  } catch {
                                    // keep href
                                  }
                                  setConfirmLinkModal({
                                    href: part.href!,
                                    host,
                                    riskLevel: msg.riskLevel,
                                    trustLevel: msg.trustLevel,
                                  });
                                }}
                                className="inline-flex items-center gap-1 underline font-semibold text-[#9A1E5B] hover:text-rose-700 break-all cursor-pointer mx-0.5"
                              >
                                {part.value}
                                <ExternalLink className="w-3 h-3 inline shrink-0" />
                              </button>
                            ) : (
                              <React.Fragment key={idx}>{part.value}</React.Fragment>
                            )
                          )}
                        </div>

                        {/* Metadata-Only Attachments Placeholder (Never Downloads/Loads Remote Images) */}
                        {msg.attachments && msg.attachments.length > 0 && (
                          <div className="space-y-1.5">
                            {msg.attachments.map((att, idx) => (
                              <div
                                key={idx}
                                className="rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] px-3 py-2 text-xs text-[#464451] flex items-center justify-between gap-2"
                              >
                                <div className="flex items-center gap-2 min-w-0">
                                  <Paperclip className="w-3.5 h-3.5 text-[#6F6C7A] shrink-0" />
                                  <span className="font-semibold capitalize">{att.type}</span>
                                  {att.name && <span className="truncate text-[#6F6C7A]">{att.name}</span>}
                                </div>
                                <span className="text-[10px] text-[#6F6C7A] shrink-0">
                                  Preview disabled for safety
                                </span>
                              </div>
                            ))}
                          </div>
                        )}

                        {/* Action Row: Why was this flagged? + Optional Ask AI */}
                        <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-black/5">
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedWhyMid(expandedWhyMid === msg.mid ? null : msg.mid)
                            }
                            className="text-xs font-semibold text-[#464451] hover:text-[#16161D] flex items-center gap-1 cursor-pointer"
                          >
                            <Info className="w-3.5 h-3.5 text-[#D9468F]" />
                            {isExpanded ? 'Why was this flagged? (shown)' : 'Why was this flagged?'}
                          </button>

                          {onAskAiAboutMessage && (
                            <button
                              type="button"
                              onClick={() => setConfirmAiMessage(msg)}
                              className="px-2.5 py-1 rounded-xl bg-[#FCECF4] border border-[#F2C4DC] hover:border-[#D9468F] text-[#9A1E5B] text-xs font-semibold flex items-center gap-1 cursor-pointer"
                            >
                              <Bot className="w-3.5 h-3.5" />
                              Ask AI to analyze this message
                            </button>
                          )}
                        </div>

                        {/* Explainable "Why was this flagged?" + "What you can do" Box */}
                        {isExpanded && (
                          <div className="rounded-2xl bg-[#FFFDF9] border border-[#E5DDD0] p-3.5 space-y-3 text-xs">
                            <div className="space-y-1.5">
                              <div className="font-bold text-[#16161D] flex items-center justify-between gap-2">
                                <span className="flex items-center gap-1.5">
                                  {isHigh ? (
                                    <AlertTriangle className="w-4 h-4 text-rose-600" />
                                  ) : (
                                    <ShieldCheck className="w-4 h-4 text-emerald-600" />
                                  )}
                                  Why was this flagged?
                                </span>
                                <span className="text-[10px] font-normal text-[#6F6C7A]">
                                  Heuristic check, not an antivirus.
                                </span>
                              </div>

                              {msg.reasons.length === 0 ? (
                                <p className="text-[#464451]">
                                  No warning signs found by our automated sender and content checks.
                                </p>
                              ) : (
                                <ul className="list-disc pl-4 space-y-1 text-[#464451]">
                                  {msg.reasons.map((r, i) => (
                                    <li key={i}>{r}</li>
                                  ))}
                                </ul>
                              )}

                              {msg.safeBrowsingChecked && (
                                <div className="text-[11px] text-[#6F6C7A]">
                                  Google Safe Browsing URL check:{' '}
                                  {msg.safeBrowsingMatches.length > 0
                                    ? `Flagged (${msg.safeBrowsingMatches.join(', ')})`
                                    : 'No match found in Safe Browsing.'}
                                </div>
                              )}
                            </div>

                            {/* What you can do / Supportive Sextortion Guidance */}
                            <div
                              className={`rounded-xl p-3 space-y-1.5 ${
                                msg.isSensitiveSextortion
                                  ? 'bg-rose-50 border border-rose-200 text-rose-950'
                                  : 'bg-[#FAF6F0] border border-[#EFE8DC] text-[#464451]'
                              }`}
                            >
                              <div className="font-bold text-[#16161D]">
                                {msg.isSensitiveSextortion
                                  ? 'Supportive safety steps — you are not alone'
                                  : 'What you can do'}
                              </div>
                              <ul className="list-disc pl-4 space-y-1 text-[11px] leading-relaxed">
                                {msg.recommendedActions.map((step, i) => (
                                  <li key={i}>{step}</li>
                                ))}
                              </ul>
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </div>

              {/* Strict Read-Only Footer (NEVER a compose box or send button) */}
              <div className="px-4 py-3 border-t border-[#EFE8DC] bg-[#FAF6F0] flex flex-wrap items-center justify-between gap-2 text-xs text-[#464451]">
                <span className="flex items-center gap-1.5 font-medium">
                  <Lock className="w-3.5 h-3.5 text-[#D9468F]" />
                  Read-only. AegisNotify never replies or changes anything on Instagram.
                </span>
                <a
                  href="https://www.instagram.com/direct/inbox/"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-[11px] font-semibold text-[#9A1E5B] hover:underline flex items-center gap-1"
                >
                  Open Instagram to reply, block, or report
                  <ExternalLink className="w-3 h-3" />
                </a>
              </div>
            </>
          )}
        </div>
      </div>

      {/* Truthful Privacy Guarantee Card */}
      <div className="rounded-3xl bg-[#FFFDF9] border border-[#E5DDD0] p-4 grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
        <div className="rounded-2xl bg-[#FAF6F0] p-3.5 space-y-1">
          <div className="font-bold text-[#16161D] flex items-center gap-1.5">
            <Lock className="w-3.5 h-3.5 text-[#D9468F]" />
            Strictly Read-Only Access
          </div>
          <p className="text-[11px] text-[#464451] leading-relaxed">
            AegisNotify only reads incoming Instagram messages via official Meta webhooks. It never
            sends replies, marks messages read, deletes chats, blocks, or modifies your Instagram account.
          </p>
        </div>
        <div className="rounded-2xl bg-[#FAF6F0] p-3.5 space-y-1">
          <div className="font-bold text-[#16161D] flex items-center gap-1.5">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />
            Encrypted & Auto-Expiring
          </div>
          <p className="text-[11px] text-[#464451] leading-relaxed">
            Instagram message text is encrypted at rest (AES-256-GCM) so you can view conversations
            inside AegisNotify, and automatically expires after {store.settings.retentionDays} day(s).
            You can delete everything in one click at any time.
          </p>
        </div>
        <div className="rounded-2xl bg-[#FAF6F0] p-3.5 space-y-1">
          <div className="font-bold text-[#16161D] flex items-center gap-1.5">
            <CheckCircle2 className="w-3.5 h-3.5 text-[#9A1E5B]" />
            Zero Auto-Send to AI
          </div>
          <p className="text-[11px] text-[#464451] leading-relaxed">
            Messages are never sent to AI automatically. Only if you click &ldquo;Ask AI to analyze
            this message&rdquo; is a redacted copy (OTPs, passwords, and phone numbers removed) shared.
          </p>
        </div>
      </div>

      {/* Safe Link Confirmation Modal */}
      {confirmLinkModal && (
        <div className="fixed inset-0 z-50 bg-black/45 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="max-w-md w-full rounded-3xl bg-[#FFFDF9] border border-[#E5DDD0] shadow-2xl p-5 space-y-4">
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-2">
                <AlertTriangle className="w-5 h-5 text-amber-600 shrink-0" />
                <h4 className="text-sm font-display font-bold text-[#16161D]">
                  Inspect link before opening
                </h4>
              </div>
              <button
                type="button"
                onClick={() => setConfirmLinkModal(null)}
                className="p-1 rounded-lg hover:bg-[#FAF6F0] cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="rounded-2xl bg-[#FAF6F0] border border-[#E5DDD0] p-3 space-y-1.5 text-xs">
              <div className="text-[10px] font-bold uppercase text-[#6F6C7A]">
                Real destination domain
              </div>
              <div className="font-mono-tech font-bold text-[#16161D] break-all">
                {confirmLinkModal.host}
              </div>
              <div className="text-[10px] font-bold uppercase text-[#6F6C7A] pt-1">Full URL</div>
              <div className="font-mono-tech text-[11px] text-[#464451] break-all">
                {confirmLinkModal.href}
              </div>
            </div>

            {(confirmLinkModal.riskLevel === 'HIGH' ||
              confirmLinkModal.riskLevel === 'MEDIUM' ||
              confirmLinkModal.trustLevel === 'unknown') && (
              <div className="rounded-2xl bg-rose-50 border border-rose-200 p-3 text-xs text-rose-900">
                <strong>Warning:</strong> This link came from a{' '}
                <strong>{trustBadgeLabel(confirmLinkModal.trustLevel).toLowerCase()}</strong> sender
                in a <strong>{confirmLinkModal.riskLevel}</strong> risk message. Do not enter your
                Instagram password or 6-digit codes on external sites.
              </div>
            )}

            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setConfirmLinkModal(null)}
                className="px-4 py-2 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-xs font-semibold text-[#16161D] cursor-pointer"
              >
                Stay Safe (Cancel)
              </button>
              <a
                href={confirmLinkModal.href}
                target="_blank"
                rel="noopener noreferrer"
                onClick={() => setConfirmLinkModal(null)}
                className="px-4 py-2 rounded-xl bg-[#16161D] hover:bg-[#2A2A35] text-[#FAF6F0] text-xs font-semibold inline-flex items-center gap-1.5"
              >
                Open Link Anyway
                <ExternalLink className="w-3.5 h-3.5" />
              </a>
            </div>
          </div>
        </div>
      )}

      {/* Opt-In Redacted Ask AI Confirmation Modal */}
      {confirmAiMessage && onAskAiAboutMessage && (
        <div className="fixed inset-0 z-50 bg-black/45 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="max-w-lg w-full rounded-3xl bg-[#FFFDF9] border border-[#E5DDD0] shadow-2xl p-5 space-y-4">
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-2">
                <Bot className="w-5 h-5 text-[#D9468F]" />
                <h4 className="text-sm font-display font-bold text-[#16161D]">
                  Ask AI to analyze this Instagram message
                </h4>
              </div>
              <button
                type="button"
                onClick={() => setConfirmAiMessage(null)}
                className="p-1 rounded-lg hover:bg-[#FAF6F0] cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <p className="text-xs text-[#464451] leading-relaxed">
              Nothing is sent to AI automatically. Before sending, AegisNotify removes OTP codes,
              passwords, tokens, and phone numbers:
            </p>
            <div className="rounded-2xl bg-[#FAF6F0] border border-[#E5DDD0] p-3 text-xs font-mono-tech text-[#16161D] max-h-40 overflow-y-auto whitespace-pre-wrap break-words">
              {redactInstagramMessageForAi(confirmAiMessage.text)}
            </div>
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setConfirmAiMessage(null)}
                className="px-4 py-2 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-xs font-semibold text-[#464451] cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => {
                  const redacted = redactInstagramMessageForAi(confirmAiMessage.text);
                  onAskAiAboutMessage({
                    id: `ig_${confirmAiMessage.mid}`,
                    title: `Analyze Instagram DM (${confirmAiMessage.riskLabel})`,
                    body: `Sender trust: ${confirmAiMessage.trustLevel}\nRisk score: ${confirmAiMessage.riskScore}/100\nReasons: ${confirmAiMessage.reasons.join('; ') || 'None'}\nRedacted message:\n${redacted}`,
                    sourceAppName: 'Instagram',
                    priority: confirmAiMessage.riskLevel === 'HIGH' ? 'CRITICAL' : 'MEDIUM',
                  });
                  setConfirmAiMessage(null);
                }}
                className="px-4 py-2 rounded-xl bg-[#D9468F] hover:bg-[#B52A70] text-white text-xs font-semibold cursor-pointer"
              >
                Send Redacted Copy to AI Assistant
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Delete All Confirmation Modal */}
      {confirmDeleteAll && (
        <div className="fixed inset-0 z-50 bg-black/45 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="max-w-md w-full rounded-3xl bg-[#FFFDF9] border border-[#E5DDD0] shadow-2xl p-5 space-y-4">
            <h4 className="text-sm font-display font-bold text-[#16161D]">
              Delete all Instagram messages from AegisNotify?
            </h4>
            <p className="text-xs text-[#464451] leading-relaxed">
              This permanently deletes all stored encrypted Instagram messages, conversations, and
              sender trust records inside AegisNotify. Your actual Instagram account is never
              touched.
            </p>
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setConfirmDeleteAll(false)}
                className="px-4 py-2 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-xs font-semibold text-[#16161D] cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void handleDeleteAll()}
                disabled={busyAction === 'delete_all'}
                className="px-4 py-2 rounded-xl bg-rose-700 hover:bg-rose-800 text-white text-xs font-semibold cursor-pointer"
              >
                {busyAction === 'delete_all' ? 'Deleting...' : 'Delete All Stored Data'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
