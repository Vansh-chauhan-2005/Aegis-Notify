'use client';

import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  Bell,
  LayoutGrid,
  MessageCircle,
  Mail,
  Settings,
  Flame,
  Bot,
  Shield,
  LogOut,
  RefreshCw,
  CheckCircle2,
  Search,
  Sparkles,
  Key,
  Sliders,
  Layers,
  KeyRound,
  UserCog,
  Menu,
  X,
  Radio,
  Zap,
  Info,
  Copy,
  Check,
  Plus,
  ArrowLeft,
  MessageSquare,
} from 'lucide-react';
import { AegisGlyphLogo } from '../../components/NothingLogos.js';
import AppIconBadge from '../../components/AppIconBadge.js';
import WhatsappDirectPanel, {
  type WhatsappDirectSnapshot,
} from '../../components/WhatsappDirectPanel.js';
import GmailInboxPanel from '../../components/GmailInboxPanel.js';
import InstagramInboxPanel from '../../components/InstagramInboxPanel.js';
import AppCatalogAndSettingsHub from '../../components/AppCatalogAndSettingsHub.js';
import EphemeralVaultSection from '../../components/EphemeralVaultSection.js';
import GeminiChatbot, { type OptedInAlertForAi } from '../../components/GeminiChatbot.js';
import SafeDiagnosticsPanel from '../../components/SafeDiagnosticsPanel.js';
import SecurityTelemetryPage from '../../components/SecurityTelemetryPage.js';
import MyPrioritiesSettingsSection from '../../components/MyPrioritiesSettingsSection.js';
import DedupSettingsSection from '../../components/DedupSettingsSection.js';
import SigningKeysSettingsSection from '../../components/SigningKeysSettingsSection.js';
import AccountSecuritySettingsSection from '../../components/AccountSecuritySettingsSection.js';
import { PriorityWhyDrawer } from '../../components/PriorityWhyDrawer.js';
import { ProvenanceStatusBadge } from '../../components/ProvenanceBadgeAndDrawer.js';
import {
  auth,
} from '../../lib/firebase/client.js';
import { gmailStore, useGmailStore } from '../../lib/integrations/gmailStore.js';
import {
  instagramClientStore,
  useInstagramStore,
} from '../../lib/integrations/instagramClientStore.js';
import TelegramLiveInboxModal from '../../components/TelegramLiveInboxModal.js';
import {
  telegramLiveStore,
  useTelegramLiveStore,
} from '../../lib/integrations/telegramLiveStore.js';
import type { UnlockedSigningKey } from '../../lib/provenance/browserCrypto.js';
import { safeReadJson } from '../../lib/http/safeJson.js';
import {
  createNavHistory,
  pushNavEntry,
  popNavEntry,
  peekPreviousNavEntry,
  formatNavEntryLabel,
  isValidDashboardTab,
  isValidSettingsSubTab,
  type DashboardTabId,
  type SettingsSubTabId,
  type NavHistoryState,
} from '../../lib/navigation/historyStack.js';

type DashboardTab = DashboardTabId;
type SettingsSubTab = SettingsSubTabId;

interface DashboardUser {
  id: string;
  firebaseUid?: string;
  phoneNumber?: string;
  email?: string;
  displayName?: string;
  emailVerified?: boolean;
  role: string;
}

interface AegisDashboardProps {
  user: DashboardUser;
  initialUnlockedSigningKey?: UnlockedSigningKey | null;
  onLogout: () => void;
}

interface LiveNotificationItem {
  notificationId: string;
  eventType: string;
  rawText: string;
  title: string;
  body: string;
  sourceAppId?: string;
  sourceAppName: string;
  priority: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  dispatchScore: number;
  timestamp: string;
  ackState: 'PENDING' | 'ACKED' | 'TIMEOUT_ESCALATED';
  priorityEngine?: any;
  provenanceReport?: any;
  gmailMessageId?: string;
  gmailRiskLevel?: 'NO_WARNING_SIGNS' | 'LOW' | 'MEDIUM' | 'HIGH';
  gmailRiskLabel?: string;
  gmailRiskReasons?: string[];
  instagramSenderId?: string;
  instagramTrustLevel?: 'trusted' | 'known' | 'unknown' | 'muted';
  instagramRiskLevel?: 'NO_WARNING_SIGNS' | 'LOW' | 'MEDIUM' | 'HIGH';
  instagramRiskLabel?: string;
  instagramRiskReasons?: string[];
  isDuplicate?: boolean;
  dedupSummary?: string;
}

function normalizeHistoryItem(item: any): LiveNotificationItem {
  const meta = item.metadata || {};
  const payload = item.sanitizedPayload || {};
  const sourceAppId = meta.sourceAppId || payload.appId || undefined;
  const sourceAppName =
    meta.sourceAppName ||
    payload.appName ||
    (String(item.eventType || '').includes('WHATSAPP')
      ? 'WhatsApp'
      : String(item.eventType || '').includes('GMAIL')
      ? 'Gmail'
      : 'AegisNotify');
  const rawTextStr = String(item.rawText || '');
  const title = payload.title || meta.title || `${sourceAppName} Alert`;
  const body = payload.body || rawTextStr || '';
  const score = typeof item.dispatchScore === 'number' ? item.dispatchScore : 0.5;
  const derivedPriority: LiveNotificationItem['priority'] =
    ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes(item.priority)
      ? item.priority
      : ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes(meta.priority)
      ? meta.priority
      : score >= 0.85
      ? 'CRITICAL'
      : score >= 0.65
      ? 'HIGH'
      : score >= 0.4
      ? 'MEDIUM'
      : 'LOW';

  const extraMeta = meta.extraMetadata || meta || {};
  const gmailMessageId =
    typeof meta.gmailMessageId === 'string'
      ? meta.gmailMessageId
      : typeof extraMeta.gmailMessageId === 'string'
      ? extraMeta.gmailMessageId
      : undefined;
  const gmailRiskLevel =
    ['NO_WARNING_SIGNS', 'LOW', 'MEDIUM', 'HIGH'].includes(meta.riskLevel)
      ? meta.riskLevel
      : ['NO_WARNING_SIGNS', 'LOW', 'MEDIUM', 'HIGH'].includes(extraMeta.riskLevel)
      ? extraMeta.riskLevel
      : undefined;
  const gmailRiskLabel =
    typeof meta.riskLabel === 'string'
      ? meta.riskLabel
      : typeof extraMeta.riskLabel === 'string'
      ? extraMeta.riskLabel
      : undefined;
  const gmailRiskReasons = Array.isArray(meta.riskReasons)
    ? meta.riskReasons.map(String)
    : Array.isArray(extraMeta.riskReasons)
    ? extraMeta.riskReasons.map(String)
    : undefined;

  const instagramSenderId =
    typeof meta.instagramSenderId === 'string'
      ? meta.instagramSenderId
      : typeof extraMeta.instagramSenderId === 'string'
      ? extraMeta.instagramSenderId
      : undefined;
  const instagramTrustLevel =
    ['trusted', 'known', 'unknown', 'muted'].includes(meta.instagramTrustLevel)
      ? meta.instagramTrustLevel
      : ['trusted', 'known', 'unknown', 'muted'].includes(extraMeta.instagramTrustLevel)
      ? extraMeta.instagramTrustLevel
      : undefined;
  const instagramRiskLevel =
    ['NO_WARNING_SIGNS', 'LOW', 'MEDIUM', 'HIGH'].includes(meta.instagramRiskLevel)
      ? meta.instagramRiskLevel
      : ['NO_WARNING_SIGNS', 'LOW', 'MEDIUM', 'HIGH'].includes(extraMeta.instagramRiskLevel)
      ? extraMeta.instagramRiskLevel
      : undefined;
  const instagramRiskLabel =
    typeof meta.instagramRiskLabel === 'string'
      ? meta.instagramRiskLabel
      : typeof extraMeta.instagramRiskLabel === 'string'
      ? extraMeta.instagramRiskLabel
      : undefined;
  const instagramRiskReasons = Array.isArray(meta.instagramRiskReasons)
    ? meta.instagramRiskReasons.map(String)
    : Array.isArray(extraMeta.instagramRiskReasons)
    ? extraMeta.instagramRiskReasons.map(String)
    : undefined;

  return {
    notificationId: String(item.notificationId || item._id || `n_${Date.now()}`),
    eventType: String(item.eventType || 'NOTIFICATION'),
    rawText: rawTextStr || String(body),
    title: String(title),
    body: String(body),
    sourceAppId,
    sourceAppName: String(sourceAppName),
    priority: derivedPriority,
    dispatchScore: score,
    timestamp: item.timestamp || item.createdAt || new Date().toISOString(),
    ackState: item.status === 'ACKNOWLEDGED' || item.ackState === 'ACKED' ? 'ACKED' : 'PENDING',
    priorityEngine: item.priorityEngine || meta.priorityEngine || null,
    provenanceReport: item.provenanceReport || null,
    gmailMessageId,
    gmailRiskLevel,
    gmailRiskLabel,
    gmailRiskReasons,
    instagramSenderId,
    instagramTrustLevel,
    instagramRiskLevel,
    instagramRiskLabel,
    instagramRiskReasons,
  };
}

export default function AegisDashboard({
  user,
  initialUnlockedSigningKey = null,
  onLogout,
}: AegisDashboardProps) {
  const [navHistory, setNavHistory] = useState<NavHistoryState>(() => {
    if (typeof window !== 'undefined') {
      const p = new URLSearchParams(window.location.search);
      const tabParam = p.get('tab');
      const subParam = p.get('sub');
      if (tabParam === 'gmail' || p.get('gmail_connected') || p.get('gmail_error')) {
        return createNavHistory({ tab: 'gmail' });
      }
      if (tabParam === 'instagram' || p.get('instagram_connected') || p.get('instagram_error') || p.get('instagram_state')) {
        return createNavHistory({ tab: 'instagram' });
      }
      if (isValidDashboardTab(tabParam)) {
        return createNavHistory({
          tab: tabParam,
          settingsSubTab: isValidSettingsSubTab(subParam) ? subParam : undefined,
        });
      }
    }
    return createNavHistory({ tab: 'feed' });
  });
  const activeTab: DashboardTab = navHistory.current.tab;
  const settingsSubTab: SettingsSubTab = navHistory.current.settingsSubTab || 'integrations';
  const previousNavEntry = peekPreviousNavEntry(navHistory);

  const syncUrlToEntry = useCallback(
    (entry: { tab: DashboardTab; settingsSubTab?: SettingsSubTab }, mode: 'push' | 'replace' = 'push') => {
      if (typeof window === 'undefined') return;
      try {
        const url = new URL(window.location.href);
        if (entry.tab === 'feed') {
          url.searchParams.delete('tab');
          url.searchParams.delete('sub');
        } else {
          url.searchParams.set('tab', entry.tab);
          if (entry.tab === 'settings' && entry.settingsSubTab && entry.settingsSubTab !== 'integrations') {
            url.searchParams.set('sub', entry.settingsSubTab);
          } else {
            url.searchParams.delete('sub');
          }
        }
        const nextUrl = `${url.pathname}${url.search}${url.hash}`;
        if (mode === 'push') {
          window.history.pushState({ aegisNav: entry }, '', nextUrl);
        } else {
          window.history.replaceState({ aegisNav: entry }, '', nextUrl);
        }
      } catch {
        // Non-fatal in sandboxed iframes
      }
    },
    []
  );

  const navigateTo = useCallback(
    (tab: DashboardTab, subTab?: SettingsSubTab) => {
      const nextEntry =
        tab === 'settings'
          ? { tab, settingsSubTab: subTab || 'integrations' }
          : { tab };
      setNavHistory((prev) => {
        const updated = pushNavEntry(prev, nextEntry);
        if (updated !== prev) {
          syncUrlToEntry(updated.current, 'push');
        }
        return updated;
      });
    },
    [syncUrlToEntry]
  );

  const handleGoBack = useCallback(() => {
    setNavHistory((prev) => {
      const updated = popNavEntry(prev, { tab: 'feed' });
      syncUrlToEntry(updated.current, 'replace');
      return updated;
    });
  }, [syncUrlToEntry]);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const onPopState = (event: PopStateEvent) => {
      const stateEntry = event.state?.aegisNav;
      if (stateEntry && isValidDashboardTab(stateEntry.tab)) {
        setNavHistory((prev) => ({
          ...prev,
          current: {
            tab: stateEntry.tab,
            settingsSubTab: isValidSettingsSubTab(stateEntry.settingsSubTab)
              ? stateEntry.settingsSubTab
              : undefined,
          },
        }));
        return;
      }
      const p = new URLSearchParams(window.location.search);
      const tabParam = p.get('tab');
      const subParam = p.get('sub');
      if (isValidDashboardTab(tabParam)) {
        setNavHistory((prev) => ({
          ...prev,
          current: {
            tab: tabParam,
            settingsSubTab: isValidSettingsSubTab(subParam) ? subParam : undefined,
          },
        }));
      } else {
        setNavHistory((prev) => popNavEntry(prev, { tab: 'feed' }));
      }
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [notifications, setNotifications] = useState<LiveNotificationItem[]>([]);
  const [loadingFeed, setLoadingFeed] = useState(true);
  const [wsConnected, setWsConnected] = useState(false);
  const [priorityFilter, setPriorityFilter] = useState<'ALL' | 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'>('ALL');
  const [feedSearch, setFeedSearch] = useState('');
  const [inspectPriorityItem, setInspectPriorityItem] = useState<LiveNotificationItem | null>(null);
  const [askAiModalItem, setAskAiModalItem] = useState<LiveNotificationItem | null>(null);
  const [optedInAlertForAi, setOptedInAlertForAi] = useState<OptedInAlertForAi | null>(null);

  // Live integration statuses shared across tabs (Gmail reads strictly from app-level singleton store)
  const [whatsappSnap, setWhatsappSnap] = useState<WhatsappDirectSnapshot | null>(null);
  const gmailStoreState = useGmailStore();
  const gmailConnected = gmailStoreState.snapshot.state === 'connected';
  const gmailEmail = gmailStoreState.snapshot.email;
  const [gmailSyncIntervalSec, setGmailSyncIntervalSec] = useState(60);
  const [pendingReaderMessageId, setPendingReaderMessageId] = useState<string | null>(null);
  const [pendingInstagramSenderId, setPendingInstagramSenderId] = useState<string | null>(null);
  const instagramStoreState = useInstagramStore();
  const instagramConnected = instagramStoreState.status?.state === 'connected';
  const instagramUnreadCount = instagramStoreState.unreadCount;
  const [telegramInboxOpen, setTelegramInboxOpen] = useState(false);
  const telegramStoreState = useTelegramLiveStore();
  const telegramConnected = telegramStoreState.status === 'connected';
  const telegramBotUsername = telegramStoreState.bot?.username || null;

  // Vault & Signing Keys state
  const [unlockedKey, setUnlockedKey] = useState<UnlockedSigningKey | null>(
    initialUnlockedSigningKey
  );
  const [isWindowBlurred, setIsWindowBlurred] = useState(false);

  // API Keys inside Settings -> Integrations
  const [apiKeys, setApiKeys] = useState<any[]>([]);
  const [newApiKeyName, setNewApiKeyName] = useState('');
  const [newlyCreatedApiKey, setNewlyCreatedApiKey] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);

  const wsRef = useRef<WebSocket | null>(null);

  const getToken = () =>
    typeof window !== 'undefined' ? window.localStorage.getItem('aegis_auth_token') || '' : '';

  const loadFeedHistory = useCallback(async () => {
    const token = getToken();
    if (!token) return;
    setLoadingFeed(true);
    try {
      const res = await fetch('/api/v1/notifications/history?limit=60', {
        headers: { Authorization: `Bearer ${token}` },
      });
      const json = await safeReadJson(res);
      const list = Array.isArray(json?.logs)
        ? json.logs
        : Array.isArray(json?.notifications)
        ? json.notifications
        : Array.isArray(json?.data?.logs)
        ? json.data.logs
        : Array.isArray(json?.data?.notifications)
        ? json.data.notifications
        : Array.isArray(json?.data)
        ? json.data
        : [];
      const normalized = list.map(normalizeHistoryItem);
      setNotifications((prev) => {
        const byId = new Map<string, LiveNotificationItem>();
        for (const item of normalized) {
          byId.set(item.notificationId, item);
        }
        for (const existing of prev) {
          if (!byId.has(existing.notificationId)) {
            byId.set(existing.notificationId, existing);
          }
        }
        return Array.from(byId.values())
          .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
          .slice(0, 100);
      });
    } catch {
      // Non-fatal
    } finally {
      setLoadingFeed(false);
    }
  }, []);

  const loadWhatsappQuickStatus = useCallback(async () => {
    const token = getToken();
    if (!token) return;
    try {
      const res = await fetch('/api/v1/whatsapp/direct', {
        headers: { Authorization: `Bearer ${token}` },
      });
      const json = await safeReadJson(res);
      if (json?.success && json?.data) {
        setWhatsappSnap(json.data);
      }
    } catch {
      // Non-fatal
    }
  }, []);

  const loadApiKeys = useCallback(async () => {
    const token = getToken();
    if (!token) return;
    try {
      const res = await fetch('/api/v1/auth/api-keys', {
        headers: { Authorization: `Bearer ${token}` },
      });
      const json = await safeReadJson(res);
      const list = Array.isArray(json?.keys)
        ? json.keys
        : Array.isArray(json?.data?.keys)
        ? json.data.keys
        : [];
      setApiKeys(list);
    } catch {
      // Non-fatal
    }
  }, []);

  const openGmailInReader = useCallback(
    (messageId: string) => {
      setPendingReaderMessageId(messageId);
      navigateTo('gmail');
    },
    [navigateTo]
  );

  useEffect(() => {
    void loadFeedHistory();
    void loadWhatsappQuickStatus();
    void loadApiKeys();
    // Quietly verify Gmail status via the app-level store (always sends X-Google-Access-Token if present)
    const token = getToken();
    if (token) {
      void gmailStore.checkStatus({ quiet: true });
    }
  }, [loadFeedHistory, loadWhatsappQuickStatus, loadApiKeys]);

  // Wire desktop notification click & feed refresh callbacks into the app-level Gmail store
  useEffect(() => {
    gmailStore.setNotificationOpenHandler(openGmailInReader);
    gmailStore.setFeedSyncedHandler(() => {
      void loadFeedHistory();
    });
    const openInstagramThread = (senderId: string) => {
      setPendingInstagramSenderId(senderId);
      navigateTo('instagram');
    };
    instagramClientStore.setOpenThreadHandler(openInstagramThread);
    if (getToken()) {
      void instagramClientStore.refreshAll();
    }
    if (user?.firebaseUid) {
      instagramClientStore.attachFirestoreListenerIfReady(user.firebaseUid);
    }

    return () => {
      gmailStore.setNotificationOpenHandler(null);
      gmailStore.setFeedSyncedHandler(null);
      instagramClientStore.setOpenThreadHandler(null);
    };
  }, [openGmailInReader, loadFeedHistory, navigateTo, user?.firebaseUid]);

  // Wire incoming Telegram Live Inbox alerts straight into the main dashboard feed & clean up polling on unmount
  useEffect(() => {
    telegramLiveStore.setDashboardAlertHandler((tgAlert) => {
      setNotifications((prev) => {
        if (prev.some((p) => p.notificationId === tgAlert.notificationId)) {
          return prev;
        }
        return [tgAlert, ...prev].slice(0, 100);
      });
    });
    return () => {
      telegramLiveStore.setDashboardAlertHandler(null);
      telegramLiveStore.stopPolling();
    };
  }, []);

  // App-level 60s visibility-aware Gmail poller (works across ALL tabs, pauses when hidden, 1 catch-up on visible)
  useEffect(() => {
    if (!gmailConnected || gmailSyncIntervalSec <= 0) return;
    if (typeof document === 'undefined') return;

    const tick = () => {
      if (document.hidden) return;
      void gmailStore.pollNewEmails({ manual: false });
    };

    const timer = setInterval(tick, gmailSyncIntervalSec * 1000);
    const onVisibilityChange = () => {
      if (!document.hidden) {
        void gmailStore.pollNewEmails({ manual: false });
      }
    };
    document.addEventListener('visibilitychange', onVisibilityChange);
    return () => {
      clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisibilityChange);
    };
  }, [gmailConnected, gmailSyncIntervalSec]);

  // Real-time WebSocket stream for instant incoming alerts
  useEffect(() => {
    const token = getToken();
    if (!token || typeof window === 'undefined') return;
    let closed = false;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;

    const connectWs = () => {
      if (closed) return;
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const url = `${proto}//${window.location.host}/ws?token=${encodeURIComponent(token)}`;
      try {
        const ws = new WebSocket(url);
        wsRef.current = ws;
        ws.onopen = () => setWsConnected(true);
        ws.onclose = () => {
          setWsConnected(false);
          if (!closed) {
            reconnectTimer = setTimeout(connectWs, 3500);
          }
        };
        ws.onerror = () => {
          setWsConnected(false);
        };
        ws.onmessage = (evt) => {
          try {
            const msg = JSON.parse(evt.data);
            if (msg?.type === 'NOTIFICATION_DISPATCH') {
              instagramClientStore.handleRealtimeNotification(msg);
              const incoming = normalizeHistoryItem(msg);
              setNotifications((prev) => {
                if (prev.some((p) => p.notificationId === incoming.notificationId)) {
                  return prev;
                }
                return [incoming, ...prev].slice(0, 100);
              });
            }
          } catch {
            // Ignore malformed socket frames
          }
        };
      } catch {
        setWsConnected(false);
      }
    };

    connectWs();
    return () => {
      closed = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      try {
        wsRef.current?.close();
      } catch {
        // ignore
      }
    };
  }, []);

  // Privacy shield window blur tracking for Ephemeral Vault
  useEffect(() => {
    const onBlur = () => setIsWindowBlurred(true);
    const onFocus = () => setIsWindowBlurred(false);
    window.addEventListener('blur', onBlur);
    window.addEventListener('focus', onFocus);
    return () => {
      window.removeEventListener('blur', onBlur);
      window.removeEventListener('focus', onFocus);
    };
  }, []);

  const handleAckNotification = async (notificationId: string) => {
    setNotifications((prev) =>
      prev.map((n) => (n.notificationId === notificationId ? { ...n, ackState: 'ACKED' } : n))
    );
    try {
      await fetch(`/api/v1/notifications/ack/${encodeURIComponent(notificationId)}`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${getToken()}` },
      });
    } catch {
      // Optimistic ack remains
    }
  };

  const handleCreateApiKey = async (e: React.FormEvent) => {
    e.preventDefault();
    const label = newApiKeyName.trim() || 'Aegis Automation Key';
    try {
      const res = await fetch('/api/v1/auth/api-keys', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${getToken()}`,
        },
        body: JSON.stringify({ name: label }),
      });
      const json = await safeReadJson(res);
      if (json?.apiKey || json?.data?.apiKey) {
        setNewlyCreatedApiKey(json.apiKey || json.data.apiKey);
        setNewApiKeyName('');
        await loadApiKeys();
      }
    } catch {
      // Non-fatal
    }
  };

  const handleSendQuickTest = async () => {
    try {
      await fetch('/api/v1/connections/test-alert', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${getToken()}`,
        },
        body: JSON.stringify({
          appId: 'whatsapp',
          title: 'AegisNotify · Live Pipeline Check',
          message: 'Real-time WebSocket stream verified. WhatsApp, Gmail, and Catalog alerts arrive here instantly.',
        }),
      });
      await loadFeedHistory();
    } catch {
      // Non-fatal
    }
  };

  const filteredNotifications = notifications.filter((n) => {
    if (priorityFilter !== 'ALL' && n.priority !== priorityFilter) return false;
    if (feedSearch.trim()) {
      const q = feedSearch.trim().toLowerCase();
      return (
        n.title.toLowerCase().includes(q) ||
        n.body.toLowerCase().includes(q) ||
        n.sourceAppName.toLowerCase().includes(q)
      );
    }
    return true;
  });

  const pendingCount = notifications.filter((n) => n.ackState !== 'ACKED').length;
  const whatsappConnected = whatsappSnap?.status === 'connected';

  const navItems: Array<{
    id: DashboardTab;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    badge?: string;
    badgeTone?: 'emerald' | 'orchid' | 'neutral';
  }> = [
    {
      id: 'feed',
      label: 'Live Alerts',
      icon: Bell,
      badge: pendingCount > 0 ? String(pendingCount) : undefined,
      badgeTone: 'orchid',
    },
    { id: 'catalog', label: 'App Catalog', icon: LayoutGrid },
    {
      id: 'whatsapp',
      label: 'WhatsApp Direct',
      icon: MessageCircle,
      badge: whatsappConnected ? 'Live' : undefined,
      badgeTone: 'emerald',
    },
    {
      id: 'gmail',
      label: 'Gmail Inbox',
      icon: Mail,
      badge: gmailConnected ? 'Sync' : undefined,
      badgeTone: 'emerald',
    },
    { id: 'settings', label: 'Settings & API', icon: Settings },
    { id: 'vault', label: 'Ephemeral Vault', icon: Flame },
    { id: 'assistant', label: 'AI Assistant', icon: Bot },
    { id: 'telemetry', label: 'Security Telemetry', icon: Shield },
    {
      id: 'instagram',
      label: 'Instagram Inbox',
      icon: MessageSquare,
      badge:
        instagramUnreadCount > 0
          ? String(instagramUnreadCount)
          : instagramConnected
          ? 'Live'
          : undefined,
      badgeTone: instagramUnreadCount > 0 ? 'orchid' : 'emerald',
    },
  ];

  return (
    <div className="min-h-screen bg-mesh-subtle text-[#16161D] flex flex-col lg:flex-row">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-64 lg:flex-col lg:fixed lg:inset-y-0 bg-[#FFFDF9] border-r border-[#E5DDD0] z-30">
        <div className="px-5 py-5 border-b border-[#EFE8DC] flex items-center gap-3">
          <div className="w-10 h-10 rounded-2xl bg-[#16161D] text-[#FAF6F0] flex items-center justify-center shadow-sm">
            <AegisGlyphLogo className="w-5 h-5" />
          </div>
          <div className="min-w-0">
            <div className="text-base font-display font-bold text-[#16161D] truncate">
              AegisNotify
            </div>
            <div className="text-[11px] text-[#6F6C7A] flex items-center gap-1.5">
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  wsConnected ? 'bg-emerald-500 animate-pulse' : 'bg-amber-400'
                }`}
              />
              {wsConnected ? 'Live Stream Open' : 'Connecting Stream...'}
            </div>
          </div>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto" aria-label="Main Navigation">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => navigateTo(item.id)}
                className={`w-full px-3.5 py-2.5 rounded-xl text-sm font-semibold flex items-center justify-between transition-all cursor-pointer ${
                  active
                    ? 'bg-[#16161D] text-[#FAF6F0] shadow-xs'
                    : 'text-[#464451] hover:bg-[#FAF6F0] hover:text-[#16161D]'
                }`}
              >
                <span className="flex items-center gap-2.5 truncate">
                  <Icon className="w-4 h-4 shrink-0" />
                  <span className="truncate">{item.label}</span>
                </span>
                {item.badge && (
                  <span
                    className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                      item.badgeTone === 'emerald'
                        ? active
                          ? 'bg-emerald-500/25 text-emerald-200'
                          : 'bg-emerald-100 text-emerald-800'
                        : active
                        ? 'bg-[#D9468F] text-white'
                        : 'bg-[#FCECF4] text-[#9A1E5B]'
                    }`}
                  >
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-[#EFE8DC] space-y-3 bg-[#FAF6F0]/60">
          <div className="min-w-0">
            <div className="text-xs font-bold text-[#16161D] truncate">
              {user.displayName || user.email || 'Aegis User'}
            </div>
            <div className="text-[11px] text-[#6F6C7A] truncate">
              {user.email || user.phoneNumber || user.role}
            </div>
          </div>
          <button
            type="button"
            onClick={onLogout}
            className="w-full py-2 px-3 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] hover:border-rose-300 hover:text-rose-700 text-xs font-semibold text-[#464451] flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" />
            Sign Out
          </button>
        </div>
      </aside>

      {/* Mobile Header */}
      <header className="lg:hidden sticky top-0 z-30 bg-[#FFFDF9]/95 backdrop-blur-md border-b border-[#E5DDD0] px-4 py-3 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          {previousNavEntry && (
            <button
              type="button"
              onClick={handleGoBack}
              aria-label={`Back to ${formatNavEntryLabel(previousNavEntry)}`}
              className="p-2 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] hover:border-[#D9468F] text-[#16161D] cursor-pointer shrink-0"
            >
              <ArrowLeft className="w-4 h-4" />
            </button>
          )}
          <div className="w-8 h-8 rounded-xl bg-[#16161D] text-[#FAF6F0] flex items-center justify-center shrink-0">
            <AegisGlyphLogo className="w-4 h-4" />
          </div>
          <span className="font-display font-bold text-base text-[#16161D] truncate">AegisNotify</span>
        </div>
        <button
          type="button"
          aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
          onClick={() => setMobileMenuOpen((v) => !v)}
          className="p-2 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-[#16161D] cursor-pointer shrink-0"
        >
          {mobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
        </button>
      </header>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="lg:hidden fixed inset-0 z-40 bg-[#16161D]/50 backdrop-blur-xs">
          <div className="w-72 max-w-[85vw] h-full bg-[#FFFDF9] border-r border-[#E5DDD0] p-4 flex flex-col justify-between">
            <div className="space-y-2">
              <div className="flex items-center justify-between pb-3 border-b border-[#EFE8DC]">
                <span className="font-display font-bold text-base">Navigation</span>
                <button
                  type="button"
                  aria-label="Close menu"
                  onClick={() => setMobileMenuOpen(false)}
                  className="p-1.5 rounded-lg text-[#6F6C7A] cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              {navItems.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      navigateTo(item.id);
                      setMobileMenuOpen(false);
                    }}
                    className={`w-full px-3.5 py-2.5 rounded-xl text-sm font-semibold flex items-center justify-between cursor-pointer ${
                      active ? 'bg-[#16161D] text-[#FAF6F0]' : 'text-[#464451] hover:bg-[#FAF6F0]'
                    }`}
                  >
                    <span className="flex items-center gap-2.5">
                      <Icon className="w-4 h-4" />
                      {item.label}
                    </span>
                    {item.badge && (
                      <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-[#FCECF4] text-[#9A1E5B]">
                        {item.badge}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
            <button
              type="button"
              onClick={onLogout}
              className="w-full py-2.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-xs font-semibold text-rose-700 flex items-center justify-center gap-1.5 cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" />
              Sign Out
            </button>
          </div>
        </div>
      )}

      {/* Main Content Area */}
      <main className="flex-1 lg:pl-64 min-w-0">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-6 lg:py-8 space-y-6">
          {/* Persistent Back Navigation Bar on every sub-page / tab */}
          {previousNavEntry && (
            <div className="flex items-center justify-between gap-3 flex-wrap pb-2 border-b border-[#EFE8DC]">
              <button
                type="button"
                onClick={handleGoBack}
                className="inline-flex items-center gap-2 px-3.5 py-2 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] hover:border-[#D9468F] hover:text-[#B52A70] text-xs font-semibold text-[#16161D] shadow-2xs transition-colors cursor-pointer"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Back to {formatNavEntryLabel(previousNavEntry)}</span>
              </button>
              <div className="text-[11px] font-medium text-[#6F6C7A] flex items-center gap-1.5">
                <span>Current:</span>
                <span className="font-semibold text-[#16161D]">
                  {formatNavEntryLabel(navHistory.current)}
                </span>
              </div>
            </div>
          )}

          {/* TAB 1: LIVE ALERTS FEED */}
          {activeTab === 'feed' && (
            <div className="space-y-6">
              <div className="flex flex-wrap items-end justify-between gap-4">
                <div>
                  <h1 className="text-2xl sm:text-3xl font-display font-bold text-[#16161D]">
                    Real-Time Notification Hub
                  </h1>
                  <p className="text-sm text-[#6F6C7A] mt-0.5">
                    Incoming WhatsApp messages, synced Gmail alerts, and connected app notifications scored in real time.
                  </p>
                </div>
                <div className="flex items-center gap-2 flex-wrap">
                  <button
                    type="button"
                    onClick={() => setTelegramInboxOpen(true)}
                    className="px-3.5 py-2 rounded-xl bg-[#FFFDF9] border border-[#26A5E4]/40 hover:border-[#26A5E4] text-xs font-semibold text-[#16161D] flex items-center gap-1.5 cursor-pointer"
                  >
                    <span
                      className={`w-2 h-2 rounded-full ${
                        telegramConnected ? 'bg-emerald-500 animate-pulse' : 'bg-[#26A5E4]'
                      }`}
                    />
                    Telegram Live Inbox
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleSendQuickTest()}
                    className="px-3.5 py-2 rounded-xl bg-[#D9468F] hover:bg-[#B52A70] text-white text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
                  >
                    <Zap className="w-3.5 h-3.5" />
                    Test Live Alert
                  </button>
                  <button
                    type="button"
                    onClick={() => void loadFeedHistory()}
                    className="px-3.5 py-2 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] hover:border-[#D9468F] text-xs font-semibold text-[#16161D] flex items-center gap-1.5 cursor-pointer"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${loadingFeed ? 'animate-spin' : ''}`} />
                    Refresh
                  </button>
                </div>
              </div>

              {/* Quick Connect Status Row for WhatsApp & Gmail */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <button
                  type="button"
                  onClick={() => navigateTo('whatsapp')}
                  className="text-left p-4 rounded-2xl bg-[#FFFDF9] border border-[#E5DDD0] hover:border-[#25D366] transition-all flex items-center justify-between gap-3 cursor-pointer"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <AppIconBadge appId="whatsapp" size="md" />
                    <div className="min-w-0">
                      <div className="text-sm font-bold text-[#16161D]">WhatsApp Direct</div>
                      <div className="text-xs text-[#6F6C7A] truncate">
                        {whatsappConnected
                          ? `Live · +${whatsappSnap?.linkedPhone || 'Linked'}`
                          : 'Click to scan QR (No Meta App)'}
                      </div>
                    </div>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded-full text-[10px] font-bold shrink-0 ${
                      whatsappConnected
                        ? 'bg-emerald-100 text-emerald-800'
                        : 'bg-[#F2ECE2] text-[#464451]'
                    }`}
                  >
                    {whatsappConnected ? 'Live' : 'Link'}
                  </span>
                </button>

                <button
                  type="button"
                  onClick={() => navigateTo('gmail')}
                  className="text-left p-4 rounded-2xl bg-[#FFFDF9] border border-[#E5DDD0] hover:border-[#EA4335] transition-all flex items-center justify-between gap-3 cursor-pointer"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <AppIconBadge appId="gmail" size="md" />
                    <div className="min-w-0">
                      <div className="text-sm font-bold text-[#16161D]">Gmail Live Sync</div>
                      <div className="text-xs text-[#6F6C7A] truncate">
                        {gmailConnected
                          ? `Syncing · ${gmailEmail || 'Connected'}`
                          : 'Connect inbox & auto-sync'}
                      </div>
                    </div>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded-full text-[10px] font-bold shrink-0 ${
                      gmailConnected
                        ? 'bg-emerald-100 text-emerald-800'
                        : 'bg-[#F2ECE2] text-[#464451]'
                    }`}
                  >
                    {gmailConnected ? 'Syncing' : 'Connect'}
                  </span>
                </button>

                <button
                  type="button"
                  onClick={() => navigateTo('catalog')}
                  className="text-left p-4 rounded-2xl bg-[#FFFDF9] border border-[#E5DDD0] hover:border-[#D9468F] transition-all flex items-center justify-between gap-3 cursor-pointer"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <div className="w-9 h-9 rounded-xl bg-[#FCECF4] border border-[#F2C4DC] text-[#B52A70] flex items-center justify-center shrink-0">
                      <LayoutGrid className="w-4 h-4" />
                    </div>
                    <div className="min-w-0">
                      <div className="text-sm font-bold text-[#16161D]">App Catalog</div>
                      <div className="text-xs text-[#6F6C7A] truncate">
                        Telegram, Slack, Discord, GitHub & 25+ apps
                      </div>
                    </div>
                  </div>
                  <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-[#FCECF4] text-[#9A1E5B] shrink-0">
                    Explore
                  </span>
                </button>
              </div>

              {/* Filter & Search Bar */}
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-1.5 flex-wrap">
                  {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((level) => (
                    <button
                      key={level}
                      type="button"
                      onClick={() => setPriorityFilter(level)}
                      className={`px-3 py-1.5 rounded-xl text-xs font-semibold transition-all cursor-pointer ${
                        priorityFilter === level
                          ? 'bg-[#16161D] text-[#FAF6F0]'
                          : 'bg-[#FFFDF9] border border-[#E5DDD0] text-[#464451] hover:border-[#D9468F]'
                      }`}
                    >
                      {level === 'ALL' ? `All (${notifications.length})` : level}
                    </button>
                  ))}
                </div>
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-[#6F6C7A] absolute left-3 top-2.5" />
                  <input
                    type="search"
                    value={feedSearch}
                    onChange={(e) => setFeedSearch(e.target.value)}
                    placeholder="Filter live alerts..."
                    aria-label="Filter live alerts"
                    className="pl-8 pr-3 py-1.5 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] text-xs text-[#16161D] focus:outline-none focus:border-[#D9468F] w-56"
                  />
                </div>
              </div>

              {/* Alerts Stream List */}
              <div className="rounded-3xl bg-[#FFFDF9] border border-[#E5DDD0] shadow-xs overflow-hidden">
                <div className="px-5 py-3.5 border-b border-[#EFE8DC] bg-[#FAF6F0]/70 flex items-center justify-between">
                  <span className="text-xs font-semibold uppercase tracking-wider text-[#6F6C7A] flex items-center gap-2">
                    <Radio className="w-3.5 h-3.5 text-[#D9468F]" />
                    Incoming Live Feed ({filteredNotifications.length})
                  </span>
                  <span className="text-[11px] font-mono-tech text-[#6F6C7A]">
                    {pendingCount} pending acknowledgment
                  </span>
                </div>

                {filteredNotifications.length === 0 ? (
                  <div className="p-12 text-center space-y-3">
                    <Bell className="w-9 h-9 text-[#C9BFB0] mx-auto" />
                    <div className="text-base font-display font-bold text-[#16161D]">
                      Your live notification stream is ready
                    </div>
                    <p className="text-xs text-[#6F6C7A] max-w-md mx-auto">
                      Link WhatsApp directly via QR code, connect Gmail for automated inbox syncing, or click <strong>Test Live Alert</strong> above to see real-time alerts arrive instantly.
                    </p>
                    <div className="flex items-center justify-center gap-2.5 pt-2 flex-wrap">
                      <button
                        type="button"
                        onClick={() => navigateTo('whatsapp')}
                        className="px-4 py-2 rounded-xl bg-[#25D366] text-white text-xs font-semibold cursor-pointer"
                      >
                        Connect WhatsApp
                      </button>
                      <button
                        type="button"
                        onClick={() => navigateTo('gmail')}
                        className="px-4 py-2 rounded-xl bg-[#EA4335] text-white text-xs font-semibold cursor-pointer"
                      >
                        Connect Gmail
                      </button>
                      <button
                        type="button"
                        onClick={() => navigateTo('catalog')}
                        className="px-4 py-2 rounded-xl bg-[#16161D] text-[#FAF6F0] text-xs font-semibold cursor-pointer"
                      >
                        Browse App Catalog
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="divide-y divide-[#EFE8DC]">
                    {filteredNotifications.map((item) => {
                      const isHighRiskGmail =
                        item.gmailRiskLevel === 'HIGH' ||
                        item.eventType === 'GMAIL_HIGH_RISK_ALERT';
                      const isHighRiskInstagram =
                        item.instagramRiskLevel === 'HIGH' ||
                        item.eventType === 'INSTAGRAM_HIGH_RISK_ALERT';
                      const isUnknownMediumInstagram =
                        item.sourceAppId === 'instagram' &&
                        item.instagramTrustLevel === 'unknown' &&
                        item.instagramRiskLevel === 'MEDIUM';
                      const isHighRiskAlert = isHighRiskGmail || isHighRiskInstagram;
                      return (
                      <div
                        key={item.notificationId}
                        className={`p-4 sm:px-5 transition-colors flex flex-col sm:flex-row sm:items-start justify-between gap-3 ${
                          isHighRiskAlert
                            ? 'bg-rose-50/80 hover:bg-rose-50 border-l-4 border-l-rose-600'
                            : isUnknownMediumInstagram
                            ? 'bg-amber-50/70 hover:bg-amber-50 border-l-4 border-l-amber-500'
                            : 'hover:bg-[#FAF6F0]/60'
                        }`}
                      >
                        <div className="flex items-start gap-3.5 min-w-0">
                          <AppIconBadge appId={item.sourceAppId} size="md" />
                          <div className="min-w-0 space-y-1">
                            <div className="flex items-center gap-2 flex-wrap">
                              <span className="text-sm font-bold text-[#16161D]">{item.title}</span>
                              <span
                                className={`px-2 py-0.5 rounded-md text-[10px] font-bold ${
                                  item.priority === 'CRITICAL'
                                    ? 'bg-rose-100 text-rose-800'
                                    : item.priority === 'HIGH'
                                    ? 'bg-amber-100 text-amber-800'
                                    : item.priority === 'LOW'
                                    ? 'bg-slate-100 text-slate-600'
                                    : 'bg-[#F2ECE2] text-[#464451]'
                                }`}
                              >
                                {item.priority}
                              </span>
                              {item.instagramTrustLevel && (
                                <span
                                  className={`px-2 py-0.5 rounded-full text-[10px] font-bold border capitalize ${
                                    item.instagramTrustLevel === 'trusted'
                                      ? 'bg-emerald-50 text-emerald-800 border-emerald-200'
                                      : item.instagramTrustLevel === 'known'
                                      ? 'bg-sky-50 text-sky-800 border-sky-200'
                                      : item.instagramTrustLevel === 'muted'
                                      ? 'bg-slate-100 text-slate-600 border-slate-300'
                                      : 'bg-amber-50 text-amber-900 border-amber-300'
                                  }`}
                                >
                                  {item.instagramTrustLevel}
                                </span>
                              )}
                              {item.gmailRiskLabel && (
                                <span
                                  className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${
                                    isHighRiskAlert
                                      ? 'bg-rose-100 text-rose-900 border-rose-300'
                                      : item.gmailRiskLevel === 'MEDIUM'
                                      ? 'bg-amber-100 text-amber-900 border-amber-300'
                                      : 'bg-emerald-50 text-emerald-800 border-emerald-200'
                                  }`}
                                  title="Heuristic check, not an antivirus."
                                >
                                  {item.gmailRiskLabel}
                                </span>
                              )}
                              <span className="text-[11px] font-mono-tech text-[#6F6C7A]">
                                Score {(item.dispatchScore * 100).toFixed(0)}%
                              </span>
                              {item.isDuplicate && (
                                <span
                                  title={item.dedupSummary || 'Detected as duplicate by AegisNotify deduplication engine'}
                                  className="px-2 py-0.5 rounded-md text-[10px] font-bold bg-amber-100 border border-amber-300 text-amber-900"
                                >
                                  Duplicate
                                </span>
                              )}
                              {item.provenanceReport && (
                                <ProvenanceStatusBadge report={item.provenanceReport} compact />
                              )}
                            </div>
                            <p className="text-xs text-[#464451] leading-relaxed break-words">
                              {item.body}
                            </p>
                            {isHighRiskAlert && (item.gmailRiskReasons || item.instagramRiskReasons) && (item.gmailRiskReasons || item.instagramRiskReasons)!.length > 0 && (
                              <div className="flex flex-wrap gap-1.5 pt-0.5">
                                {(item.instagramRiskReasons || item.gmailRiskReasons || []).slice(0, 3).map((reason, idx) => (
                                  <span
                                    key={idx}
                                    className="px-2 py-0.5 rounded bg-rose-100 text-rose-900 text-[10px] font-semibold"
                                  >
                                    {reason}
                                  </span>
                                ))}
                                <span className="text-[10px] text-rose-800 self-center">
                                  Heuristic check, not an antivirus.
                                </span>
                              </div>
                            )}
                            <div className="text-[11px] font-mono-tech text-[#6F6C7A]">
                              {item.sourceAppName} · {new Date(item.timestamp).toLocaleString()}
                            </div>
                          </div>
                        </div>

                        <div className="flex items-center gap-2 shrink-0 flex-wrap">
                          {item.instagramSenderId && (
                            <button
                              type="button"
                              onClick={() => {
                                setPendingInstagramSenderId(item.instagramSenderId!);
                                navigateTo('instagram');
                              }}
                              className={`px-2.5 py-1.5 rounded-xl text-xs font-semibold flex items-center gap-1 cursor-pointer ${
                                isHighRiskInstagram
                                  ? 'bg-rose-700 hover:bg-rose-800 text-white'
                                  : 'bg-[#FFFDF9] border border-[#E5DDD0] hover:border-[#D9468F] text-[#16161D]'
                              }`}
                            >
                              <MessageSquare className="w-3.5 h-3.5" />
                              {isHighRiskInstagram ? 'Inspect DM Safely' : 'Open Instagram DM'}
                            </button>
                          )}
                          {item.gmailMessageId && (
                            <button
                              type="button"
                              onClick={() => openGmailInReader(item.gmailMessageId!)}
                              className={`px-2.5 py-1.5 rounded-xl text-xs font-semibold flex items-center gap-1 cursor-pointer ${
                                isHighRiskGmail
                                  ? 'bg-rose-700 hover:bg-rose-800 text-white'
                                  : 'bg-[#FFFDF9] border border-[#E5DDD0] hover:border-[#D9468F] text-[#16161D]'
                              }`}
                            >
                              <Mail className="w-3.5 h-3.5" />
                              Open Email
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => setAskAiModalItem(item)}
                            className="px-2.5 py-1.5 rounded-xl bg-[#FCECF4] border border-[#F2C4DC] text-xs font-semibold text-[#9A1E5B] hover:border-[#D9468F] flex items-center gap-1 cursor-pointer"
                          >
                            <Bot className="w-3.5 h-3.5" />
                            Ask AI
                          </button>
                          <button
                            type="button"
                            onClick={() => setInspectPriorityItem(item)}
                            className="px-2.5 py-1.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-xs font-semibold text-[#464451] hover:border-[#D9468F] flex items-center gap-1 cursor-pointer"
                          >
                            <Info className="w-3.5 h-3.5" />
                            Why?
                          </button>
                          {item.ackState === 'ACKED' ? (
                            <span className="px-2.5 py-1.5 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-700 text-xs font-semibold inline-flex items-center gap-1">
                              <CheckCircle2 className="w-3.5 h-3.5" />
                              Acked
                            </span>
                          ) : (
                            <button
                              type="button"
                              onClick={() => void handleAckNotification(item.notificationId)}
                              className="px-3 py-1.5 rounded-xl bg-[#16161D] hover:bg-[#2A2A35] text-[#FAF6F0] text-xs font-semibold cursor-pointer"
                            >
                              Acknowledge
                            </button>
                          )}
                        </div>
                      </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 2: APP CATALOG */}
          {activeTab === 'catalog' && (
            <AppCatalogAndSettingsHub
              whatsappConnected={whatsappConnected}
              whatsappPhone={whatsappSnap?.linkedPhone}
              gmailConnected={gmailConnected}
              gmailEmail={gmailEmail}
              telegramConnected={telegramConnected}
              telegramBotUsername={telegramBotUsername}
              instagramConnected={instagramConnected}
              instagramUnreadCount={instagramUnreadCount}
              onOpenWhatsapp={() => navigateTo('whatsapp')}
              onOpenGmail={() => navigateTo('gmail')}
              onOpenTelegram={() => setTelegramInboxOpen(true)}
              onOpenInstagram={() => navigateTo('instagram')}
              onAlertSynced={() => void loadFeedHistory()}
            />
          )}

          {/* TAB 3: WHATSAPP DIRECT */}
          {activeTab === 'whatsapp' && (
            <div className="space-y-4">
              <div>
                <h1 className="text-2xl font-display font-bold text-[#16161D]">
                  WhatsApp Direct Real-Time Sync
                </h1>
                <p className="text-sm text-[#6F6C7A]">
                  Connect your WhatsApp account directly via QR code or 8-digit pairing code — zero Meta Business App setup.
                </p>
              </div>
              <WhatsappDirectPanel
                onAlertSynced={() => void loadFeedHistory()}
                onStatusChange={(snap) => setWhatsappSnap(snap)}
              />
            </div>
          )}

          {/* TAB 4: GMAIL INBOX */}
          {activeTab === 'gmail' && (
            <div className="space-y-4">
              <div>
                <h1 className="text-2xl font-display font-bold text-[#16161D]">
                  Gmail Automated Sync & Inbox Manager
                </h1>
                <p className="text-sm text-[#6F6C7A]">
                  Stream unread emails into AegisNotify automatically and manage your inbox with built-in safety confirmations.
                </p>
              </div>
              <GmailInboxPanel
                appUserEmail={user?.email || null}
                autoSyncIntervalSec={gmailSyncIntervalSec}
                onAutoSyncIntervalChange={setGmailSyncIntervalSec}
                onAlertSynced={() => void loadFeedHistory()}
                externalOpenMessageId={pendingReaderMessageId}
                onExternalOpenHandled={() => setPendingReaderMessageId(null)}
                onAskAiAboutEmail={(payload) => {
                  setOptedInAlertForAi(payload);
                  navigateTo('assistant');
                }}
              />
            </div>
          )}

          {/* TAB 5: SETTINGS & SEAMLESS API DASHBOARD */}
          {activeTab === 'settings' && (
            <div className="space-y-6">
              <div>
                <h1 className="text-2xl font-display font-bold text-[#16161D]">
                  Settings & Seamless API Dashboard
                </h1>
                <p className="text-sm text-[#6F6C7A]">
                  Configure WhatsApp direct link, Gmail auto-sync, connected app streams, API keys, priority scoring, deduplication, and account security in one place.
                </p>
              </div>

              {/* Settings Sub-Navigation */}
              <div className="flex items-center gap-2 flex-wrap border-b border-[#E5DDD0] pb-3">
                {[
                  { id: 'integrations', label: 'Connected Apps & API', icon: Sparkles },
                  { id: 'priorities', label: 'My Priorities', icon: Sliders },
                  { id: 'dedup', label: 'Deduplication', icon: Layers },
                  { id: 'keys', label: 'Signing Keys', icon: KeyRound },
                  { id: 'account', label: 'Account & Devices', icon: UserCog },
                ].map((sub) => {
                  const Icon = sub.icon;
                  const active = settingsSubTab === sub.id;
                  return (
                    <button
                      key={sub.id}
                      type="button"
                      onClick={() => navigateTo('settings', sub.id as SettingsSubTab)}
                      className={`px-3.5 py-2 rounded-xl text-xs font-semibold flex items-center gap-1.5 transition-all cursor-pointer ${
                        active
                          ? 'bg-[#16161D] text-[#FAF6F0]'
                          : 'bg-[#FFFDF9] border border-[#E5DDD0] text-[#464451] hover:border-[#D9468F]'
                      }`}
                    >
                      <Icon className="w-3.5 h-3.5" />
                      {sub.label}
                    </button>
                  );
                })}
              </div>

              {settingsSubTab === 'integrations' && (
                <div className="space-y-6">
                  {/* Safe Diagnostics & Assistant Health Check ("Test Assistant") */}
                  <SafeDiagnosticsPanel showAssistantHealthCheck={true} defaultOpen={true} />

                  {/* Direct WhatsApp + Gmail right inside Settings Dashboard */}
                  <WhatsappDirectPanel
                    compact
                    onAlertSynced={() => void loadFeedHistory()}
                    onStatusChange={(snap) => setWhatsappSnap(snap)}
                  />
                  <GmailInboxPanel
                    compact
                    appUserEmail={user?.email || null}
                    autoSyncIntervalSec={gmailSyncIntervalSec}
                    onAutoSyncIntervalChange={setGmailSyncIntervalSec}
                    onAlertSynced={() => void loadFeedHistory()}
                    onAskAiAboutEmail={(payload) => {
                      setOptedInAlertForAi(payload);
                      navigateTo('assistant');
                    }}
                  />

                  {/* Full App Catalog Seamless Connectors */}
                  <AppCatalogAndSettingsHub
                    compactHeader
                    whatsappConnected={whatsappConnected}
                    whatsappPhone={whatsappSnap?.linkedPhone}
                    gmailConnected={gmailConnected}
                    gmailEmail={gmailEmail}
                    telegramConnected={telegramConnected}
                    telegramBotUsername={telegramBotUsername}
                    instagramConnected={instagramConnected}
                    instagramUnreadCount={instagramUnreadCount}
                    onOpenWhatsapp={() => navigateTo('whatsapp')}
                    onOpenGmail={() => navigateTo('gmail')}
                    onOpenTelegram={() => setTelegramInboxOpen(true)}
                    onOpenInstagram={() => navigateTo('instagram')}
                    onAlertSynced={() => void loadFeedHistory()}
                  />

                  {/* Direct API Keys Provisioning inside Settings */}
                  <div className="rounded-3xl bg-[#FFFDF9] border border-[#E5DDD0] p-6 space-y-4">
                    <div className="flex items-center gap-2.5">
                      <Key className="w-5 h-5 text-[#D9468F]" />
                      <div>
                        <h3 className="text-base font-display font-bold text-[#16161D]">
                          Aegis Ingest API Keys
                        </h3>
                        <p className="text-xs text-[#6F6C7A]">
                          Generate scoped API keys for custom backend services calling <code className="font-mono-tech">/api/v1/notifications/ingest</code>.
                        </p>
                      </div>
                    </div>

                    <form onSubmit={handleCreateApiKey} className="flex flex-wrap gap-2">
                      <input
                        type="text"
                        value={newApiKeyName}
                        onChange={(e) => setNewApiKeyName(e.target.value)}
                        placeholder="Key label (e.g. Production Monitor)"
                        aria-label="New API key label"
                        className="flex-1 min-w-[200px] px-3.5 py-2 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-xs text-[#16161D] focus:outline-none focus:border-[#D9468F]"
                      />
                      <button
                        type="submit"
                        className="px-4 py-2 rounded-xl bg-[#16161D] hover:bg-[#2A2A35] text-[#FAF6F0] text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
                      >
                        <Plus className="w-3.5 h-3.5" />
                        Generate Key
                      </button>
                    </form>

                    {newlyCreatedApiKey && (
                      <div className="p-3.5 rounded-2xl bg-emerald-50 border border-emerald-200 flex items-center justify-between gap-3">
                        <code className="text-xs font-mono-tech text-emerald-950 truncate">
                          {newlyCreatedApiKey}
                        </code>
                        <button
                          type="button"
                          onClick={() => {
                            void navigator.clipboard?.writeText(newlyCreatedApiKey).catch(() => {});
                            setCopiedKey(true);
                            setTimeout(() => setCopiedKey(false), 1800);
                          }}
                          className="px-3 py-1.5 rounded-lg bg-white border border-emerald-200 text-xs font-semibold text-emerald-800 flex items-center gap-1 shrink-0 cursor-pointer"
                        >
                          {copiedKey ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                          {copiedKey ? 'Copied' : 'Copy'}
                        </button>
                      </div>
                    )}

                    {apiKeys.length > 0 && (
                      <div className="divide-y divide-[#EFE8DC] rounded-2xl border border-[#E5DDD0] bg-[#FAF6F0]">
                        {apiKeys.map((k: any, idx: number) => (
                          <div
                            key={k.id || k.prefix || idx}
                            className="px-4 py-2.5 flex items-center justify-between text-xs"
                          >
                            <span className="font-semibold text-[#16161D]">
                              {k.name || k.label || 'API Key'}
                            </span>
                            <span className="font-mono-tech text-[#6F6C7A]">
                              {k.prefix || k.maskedKey || 'aegis_****'}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}

              {settingsSubTab === 'priorities' && (
                <MyPrioritiesSettingsSection
                  userId={user.id}
                  firebaseUid={user.firebaseUid || auth.currentUser?.uid || null}
                />
              )}

              {settingsSubTab === 'dedup' && (
                <DedupSettingsSection
                  userId={user.id}
                  firebaseUid={user.firebaseUid || auth.currentUser?.uid || null}
                />
              )}

              {settingsSubTab === 'keys' && (
                <SigningKeysSettingsSection
                  userId={user.id}
                  unlockedKey={unlockedKey}
                  onUnlockedKeyChange={setUnlockedKey}
                />
              )}

              {settingsSubTab === 'account' && (
                <AccountSecuritySettingsSection
                  userId={user.id}
                  userEmail={user.email}
                  token={getToken() || null}
                  firebaseUser={auth.currentUser}
                  onForceLogoutAll={onLogout}
                />
              )}
            </div>
          )}

          {/* TAB 6: EPHEMERAL VAULT */}
          {activeTab === 'vault' && (
            <EphemeralVaultSection
              userId={user.id}
              privacyShieldEnabled={true}
              isWindowBlurred={isWindowBlurred}
            />
          )}

          {/* TAB 7: AI ASSISTANT */}
          {activeTab === 'assistant' && (
            <GeminiChatbot
              optedInAlert={optedInAlertForAi}
              onClearOptedInAlert={() => setOptedInAlertForAi(null)}
            />
          )}

          {/* TAB 8: SECURITY TELEMETRY */}
          {activeTab === 'telemetry' && <SecurityTelemetryPage user={user} />}

          {/* TAB 9: INSTAGRAM INBOX (READ-ONLY + UNKNOWN-SENDER PROTECTION) */}
          {activeTab === 'instagram' && (
            <div className="space-y-4">
              <div>
                <h1 className="text-2xl font-display font-bold text-[#16161D]">
                  Instagram Inbox &amp; Unknown-Sender Protection
                </h1>
                <p className="text-sm text-[#6F6C7A]">
                  Read-only Instagram message alerts, conversation viewer, and unknown-sender scam &amp; phishing detection.
                </p>
              </div>
              <InstagramInboxPanel
                userUid={user?.firebaseUid}
                externalOpenSenderId={pendingInstagramSenderId}
                onExternalOpenHandled={() => setPendingInstagramSenderId(null)}
                onAlertSynced={() => void loadFeedHistory()}
                onAskAiAboutMessage={(payload) => {
                  setOptedInAlertForAi(payload);
                  navigateTo('assistant');
                }}
              />
            </div>
          )}
        </div>
      </main>

      {/* Priority Why Drawer */}
      <PriorityWhyDrawer
        item={inspectPriorityItem}
        onClose={() => setInspectPriorityItem(null)}
        onFeedbackSubmitted={() => void loadFeedHistory()}
      />

      {/* Explicit Privacy Warning Modal before sending any decrypted alert to AI */}
      {askAiModalItem && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#16161D]/60 backdrop-blur-xs p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="ask-ai-modal-title"
        >
          <div className="w-full max-w-md rounded-2xl bg-[#FFFDF9] border border-[#E5DDD0] shadow-2xl p-6 space-y-4">
            <div className="flex items-start gap-3">
              <div className="w-10 h-10 rounded-xl bg-amber-100 text-amber-800 flex items-center justify-center shrink-0">
                <Bot className="w-5 h-5" />
              </div>
              <div>
                <h4
                  id="ask-ai-modal-title"
                  className="text-base font-display font-bold text-[#16161D]"
                >
                  Ask AI About This Message?
                </h4>
                <p className="text-xs text-[#6F6C7A] mt-0.5">
                  Explicit privacy confirmation required
                </p>
              </div>
            </div>

            <div className="p-3 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-xs space-y-1">
              <div className="font-bold text-[#16161D]">{askAiModalItem.title}</div>
              <div className="text-[#464451] line-clamp-3">{askAiModalItem.body}</div>
            </div>

            <div className="p-3 rounded-xl bg-amber-50 border border-amber-200 text-xs text-amber-950 leading-relaxed">
              <strong>Privacy notice:</strong> Sending this alert shares its title and body text with our server-side AI provider (Google Gemini) so it can answer your question. Never send encryption passphrases, private keys, API keys, or one-time login codes.
            </div>

            <div className="flex items-center justify-end gap-2.5 pt-1">
              <button
                type="button"
                onClick={() => setAskAiModalItem(null)}
                className="px-4 py-2 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-xs font-semibold text-[#464451] hover:text-[#16161D] cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => {
                  setOptedInAlertForAi({
                    id: askAiModalItem.notificationId,
                    title: askAiModalItem.title,
                    body: askAiModalItem.body,
                    sourceAppName: askAiModalItem.sourceAppName,
                    priority: askAiModalItem.priority,
                  });
                  setAskAiModalItem(null);
                  navigateTo('assistant');
                }}
                className="px-4 py-2 rounded-xl bg-[#D9468F] hover:bg-[#B52A70] text-white text-xs font-semibold cursor-pointer"
              >
                I Understand — Ask AI
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Floating In-App New-Email Alert Toasts (prominent crimson styling for HIGH-risk emails) */}
      {gmailStoreState.toastAlerts.length > 0 && (
        <div
          aria-live="polite"
          className="fixed bottom-4 right-4 z-40 w-full max-w-sm space-y-2.5 pointer-events-none px-2 sm:px-0"
        >
          {gmailStoreState.toastAlerts.slice(0, 3).map((toast) => {
            const isHigh = toast.riskLevel === 'HIGH';
            return (
              <div
                key={toast.id}
                className={`pointer-events-auto rounded-2xl shadow-xl border p-4 space-y-2 ${
                  isHigh
                    ? 'bg-rose-50 border-rose-400 text-rose-950'
                    : 'bg-[#FFFDF9] border-[#E5DDD0] text-[#16161D]'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                          isHigh
                            ? 'bg-rose-700 text-white'
                            : 'bg-[#FCECF4] text-[#9A1E5B]'
                        }`}
                      >
                        {isHigh ? 'HIGH RISK EMAIL' : 'New Gmail Alert'}
                      </span>
                      <span className="text-[11px] font-semibold truncate max-w-[180px]">
                        {toast.from}
                      </span>
                    </div>
                    <div className="text-xs font-bold mt-1 truncate">{toast.subject}</div>
                  </div>
                  <button
                    type="button"
                    aria-label="Dismiss email alert"
                    onClick={() => gmailStore.dismissToast(toast.id)}
                    className="p-1 rounded-lg text-[#6F6C7A] hover:text-[#16161D] cursor-pointer shrink-0"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>

                {toast.snippet && (
                  <p className="text-[11px] text-[#464451] line-clamp-2">{toast.snippet}</p>
                )}

                {isHigh && toast.riskReasons.length > 0 && (
                  <div className="text-[10px] text-rose-900 font-semibold">
                    Warning: {toast.riskReasons.join(' · ')}
                  </div>
                )}

                <div className="flex items-center justify-between gap-2 pt-0.5">
                  <span className="text-[10px] text-[#6F6C7A]">
                    Heuristic check, not an antivirus.
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      gmailStore.dismissToast(toast.id);
                      openGmailInReader(toast.gmailMessageId);
                    }}
                    className={`px-3 py-1 rounded-lg text-[11px] font-semibold cursor-pointer ${
                      isHigh
                        ? 'bg-rose-700 hover:bg-rose-800 text-white'
                        : 'bg-[#16161D] hover:bg-[#2A2A35] text-[#FAF6F0]'
                    }`}
                  >
                    {isHigh ? 'Inspect Safely' : 'Open Email'}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
      {/* Floating In-App Instagram Message Alert Toasts (top-right so they never block conversation list or Gmail toasts) */}
      {instagramStoreState.toastAlerts.length > 0 && (
        <div
          aria-live="polite"
          className="fixed top-4 right-4 z-40 w-full max-w-sm space-y-2.5 pointer-events-none px-2 sm:px-0"
        >
          {instagramStoreState.toastAlerts.slice(0, 2).map((toast) => {
            const isHigh = toast.riskLevel === 'HIGH';
            const isUnknownMed = toast.trustLevel === 'unknown' && toast.riskLevel === 'MEDIUM';
            return (
              <div
                key={toast.id}
                className={`pointer-events-auto rounded-2xl shadow-xl border p-4 space-y-2 ${
                  isHigh
                    ? 'bg-rose-50 border-rose-400 text-rose-950'
                    : isUnknownMed
                    ? 'bg-amber-50 border-amber-400 text-amber-950'
                    : 'bg-[#FFFDF9] border-[#E5DDD0] text-[#16161D]'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                          isHigh
                            ? 'bg-rose-700 text-white'
                            : isUnknownMed
                            ? 'bg-amber-600 text-white'
                            : 'bg-[#FCECF4] text-[#9A1E5B]'
                        }`}
                      >
                        {isHigh
                          ? 'HIGH RISK INSTAGRAM DM'
                          : isUnknownMed
                          ? 'UNKNOWN SENDER · CAUTION'
                          : 'New Instagram DM'}
                      </span>
                      {toast.isTest && (
                        <span className="px-1.5 py-0.5 rounded bg-black/10 text-[9px] font-bold">
                          TEST
                        </span>
                      )}
                    </div>
                    <div className="text-xs font-bold mt-1 truncate">{toast.senderLabel}</div>
                  </div>
                  <button
                    type="button"
                    aria-label="Dismiss Instagram alert"
                    onClick={() => instagramClientStore.dismissToast(toast.id)}
                    className="p-1 rounded-lg text-[#6F6C7A] hover:text-[#16161D] cursor-pointer shrink-0"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>

                <p className="text-[11px] text-[#464451] line-clamp-2">{toast.preview}</p>

                {isHigh && toast.reasons.length > 0 && (
                  <div className="text-[10px] text-rose-900 font-semibold">
                    Warning: {toast.reasons.slice(0, 2).join(' · ')}
                  </div>
                )}

                <div className="flex items-center justify-between gap-2 pt-0.5">
                  <span className="text-[10px] text-[#6F6C7A]">
                    Heuristic check, not an antivirus.
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      instagramClientStore.dismissToast(toast.id);
                      setPendingInstagramSenderId(toast.senderId);
                      navigateTo('instagram');
                    }}
                    className={`px-3 py-1 rounded-lg text-[11px] font-semibold cursor-pointer ${
                      isHigh
                        ? 'bg-rose-700 hover:bg-rose-800 text-white'
                        : 'bg-[#16161D] hover:bg-[#2A2A35] text-[#FAF6F0]'
                    }`}
                  >
                    {isHigh ? 'Inspect Safely' : 'Open Conversation'}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Telegram Live Inbox Modal */}
      <TelegramLiveInboxModal
        isOpen={telegramInboxOpen}
        onClose={() => setTelegramInboxOpen(false)}
      />
    </div>
  );
}
