'use client';

import React, { useState, useEffect, useCallback } from 'react';
import {
  Search,
  CheckCircle2,
  Zap,
  ExternalLink,
  Plug,
  Pause,
  Play,
  Trash2,
  Copy,
  Check,
  X,
  AlertCircle,
  RefreshCw,
  ArrowRight,
  ArrowLeft,
  Radio,
} from 'lucide-react';
import {
  APP_CATALOG,
  APP_CATEGORIES,
  type AppCategory,
  type CatalogApp,
} from '../data/appCatalog.js';
import AppIconBadge from './AppIconBadge.js';
import { getAppConnectionMode } from '../lib/integrations/realtimeHelpers.js';
import { safeReadJson } from '../lib/http/safeJson.js';

export interface UserConnectionItem {
  id: string;
  appId: string;
  appName: string;
  category: string;
  connectionType: string;
  label: string;
  secretMask: string;
  hasBotToken: boolean;
  externalWebhookUrl?: string;
  webhookRegistered?: boolean;
  webhookNote?: string;
  enabled: boolean;
  receivedCount: number;
  lastReceivedAt?: string;
  ingestPath: string;
}

interface AppCatalogAndSettingsHubProps {
  whatsappConnected: boolean;
  whatsappPhone?: string | null;
  gmailConnected: boolean;
  gmailEmail?: string | null;
  telegramConnected?: boolean;
  telegramBotUsername?: string | null;
  instagramConnected?: boolean;
  instagramUnreadCount?: number;
  onOpenWhatsapp: () => void;
  onOpenGmail: () => void;
  onOpenTelegram?: () => void;
  onOpenInstagram?: () => void;
  onAlertSynced: () => void;
  compactHeader?: boolean;
}

export default function AppCatalogAndSettingsHub({
  whatsappConnected,
  whatsappPhone,
  gmailConnected,
  gmailEmail,
  telegramConnected = false,
  telegramBotUsername = null,
  instagramConnected = false,
  instagramUnreadCount = 0,
  onOpenWhatsapp,
  onOpenGmail,
  onOpenTelegram,
  onOpenInstagram,
  onAlertSynced,
  compactHeader = false,
}: AppCatalogAndSettingsHubProps) {
  const [connections, setConnections] = useState<UserConnectionItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [selectedCategory, setSelectedCategory] = useState<'All' | AppCategory>('All');
  const [toast, setToast] = useState<{ type: 'success' | 'error'; text: string } | null>(null);
  const [busyAppId, setBusyAppId] = useState<string | null>(null);

  // Seamless Connection Modal State
  const [modalApp, setModalApp] = useState<CatalogApp | null>(null);
  const [connLabel, setConnLabel] = useState('');
  const [botToken, setBotToken] = useState('');
  const [externalWebhookUrl, setExternalWebhookUrl] = useState('');
  const [registerTgWebhook, setRegisterTgWebhook] = useState(true);
  const [createdSecret, setCreatedSecret] = useState<{
    connectionId: string;
    ingestUrl: string;
    secret: string;
    appName: string;
    appId: string;
  } | null>(null);
  const [copiedField, setCopiedField] = useState<string | null>(null);

  const getToken = () =>
    typeof window !== 'undefined' ? window.localStorage.getItem('aegis_auth_token') || '' : '';

  const loadConnections = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/v1/connections', {
        headers: { Authorization: `Bearer ${getToken()}` },
      });
      const json = await safeReadJson(res);
      if (json?.success && Array.isArray(json?.data?.connections)) {
        setConnections(json.data.connections);
      }
    } catch {
      // Non-fatal
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadConnections();
  }, [loadConnections]);

  const showToast = (type: 'success' | 'error', text: string) => {
    setToast({ type, text });
    setTimeout(() => {
      setToast((prev) => (prev?.text === text ? null : prev));
    }, 5000);
  };

  const getConnectionForApp = (appId: string) =>
    connections.find((c) => c.appId === appId) || null;

  const handleOpenConnectModal = (app: CatalogApp) => {
    if (app.id === 'whatsapp') {
      onOpenWhatsapp();
      return;
    }
    if (app.id === 'gmail') {
      onOpenGmail();
      return;
    }
    setModalApp(app);
    setConnLabel(`${app.name} Live Stream`);
    setBotToken('');
    setExternalWebhookUrl('');
    setRegisterTgWebhook(true);
    setCreatedSecret(null);
  };

  const handleCreateConnection = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!modalApp) return;
    setBusyAppId(modalApp.id);
    try {
      const res = await fetch('/api/v1/connections', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${getToken()}`,
        },
        body: JSON.stringify({
          appId: modalApp.id,
          label: connLabel.trim() || `${modalApp.name} Live Stream`,
          ...(botToken.trim() ? { botToken: botToken.trim() } : {}),
          ...(externalWebhookUrl.trim() ? { externalWebhookUrl: externalWebhookUrl.trim() } : {}),
          registerWebhook: Boolean(botToken.trim() && registerTgWebhook),
        }),
      });
      const json = await safeReadJson(res);
      if (!res.ok || !json?.success) {
        throw new Error(json?.message || 'Could not create connection.');
      }
      setCreatedSecret({
        connectionId: json.data.connection.id,
        ingestUrl: json.data.ingestUrl,
        secret: json.data.signingSecretShownOnce,
        appName: modalApp.name,
        appId: modalApp.id,
      });
      showToast('success', `${modalApp.name} connected! Real-time ingest endpoint is active.`);
      await loadConnections();
    } catch (err: any) {
      showToast('error', err?.message || 'Failed to connect app.');
    } finally {
      setBusyAppId(null);
    }
  };

  const handleSendTestAlert = async (appId: string, connectionId?: string) => {
    setBusyAppId(`test_${appId}`);
    try {
      const res = await fetch('/api/v1/connections/test-alert', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${getToken()}`,
        },
        body: JSON.stringify({ appId, connectionId }),
      });
      const json = await safeReadJson(res);
      if (!res.ok || !json?.success) {
        throw new Error(json?.message || 'Could not send live test alert.');
      }
      showToast('success', json.message || 'Live test alert streamed to your dashboard feed!');
      onAlertSynced();
      await loadConnections();
    } catch (err: any) {
      showToast('error', err?.message || 'Failed to stream live test alert.');
    } finally {
      setBusyAppId(null);
    }
  };

  const handleToggleEnabled = async (conn: UserConnectionItem) => {
    setBusyAppId(`toggle_${conn.id}`);
    try {
      const res = await fetch('/api/v1/connections', {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${getToken()}`,
        },
        body: JSON.stringify({ id: conn.id, enabled: !conn.enabled }),
      });
      const json = await safeReadJson(res);
      if (!res.ok || !json?.success) {
        throw new Error(json?.message || 'Unable to update connection status.');
      }
      showToast('success', json.message);
      await loadConnections();
    } catch (err: any) {
      showToast('error', err?.message || 'Failed to update connection.');
    } finally {
      setBusyAppId(null);
    }
  };

  const handleDisconnect = async (conn: UserConnectionItem) => {
    setBusyAppId(`del_${conn.id}`);
    try {
      const res = await fetch(`/api/v1/connections?id=${encodeURIComponent(conn.id)}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${getToken()}` },
      });
      const json = await safeReadJson(res);
      if (!res.ok || !json?.success) {
        throw new Error(json?.message || 'Unable to disconnect.');
      }
      showToast('success', `${conn.appName} disconnected.`);
      await loadConnections();
    } catch (err: any) {
      showToast('error', err?.message || 'Disconnect failed.');
    } finally {
      setBusyAppId(null);
    }
  };

  const copyText = (key: string, value: string) => {
    void navigator.clipboard?.writeText(value).catch(() => {});
    setCopiedField(key);
    setTimeout(() => setCopiedField(null), 1800);
  };

  const filteredApps = APP_CATALOG.filter((app) => {
    if (selectedCategory !== 'All' && app.category !== selectedCategory) return false;
    if (search.trim()) {
      const q = search.trim().toLowerCase();
      return (
        app.name.toLowerCase().includes(q) ||
        app.category.toLowerCase().includes(q) ||
        app.description.toLowerCase().includes(q)
      );
    }
    return true;
  });

  const totalConnectedCount =
    connections.filter((c) => c.enabled).length +
    (whatsappConnected ? 1 : 0) +
    (gmailConnected ? 1 : 0);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h2 className={`${compactHeader ? 'text-xl' : 'text-2xl'} font-display font-bold text-[#16161D]`}>
            {compactHeader ? 'Seamless API Integrations & App Catalog' : 'App Catalog & Live Connectors'}
          </h2>
          <p className="text-sm text-[#6F6C7A] mt-0.5">
            Connect WhatsApp directly without Meta setup, sync Gmail in real time, and enable 1-click live alert streams for any app.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <span className="px-3 py-1.5 rounded-xl bg-[#FCECF4] border border-[#F2C4DC] text-xs font-semibold text-[#9A1E5B] flex items-center gap-1.5">
            <Radio className="w-3.5 h-3.5 animate-pulse" />
            {totalConnectedCount} Active Live Stream{totalConnectedCount === 1 ? '' : 's'}
          </span>
          <button
            type="button"
            onClick={() => void loadConnections()}
            className="px-3 py-1.5 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] text-xs font-semibold text-[#464451] hover:border-[#D9468F] flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {toast && (
        <div
          className={`px-4 py-3 rounded-2xl border text-xs font-medium flex items-center justify-between gap-3 ${
            toast.type === 'success'
              ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
              : 'bg-rose-50 border-rose-200 text-rose-900'
          }`}
        >
          <div className="flex items-center gap-2">
            {toast.type === 'success' ? (
              <CheckCircle2 className="w-4 h-4 shrink-0" />
            ) : (
              <AlertCircle className="w-4 h-4 shrink-0" />
            )}
            <span>{toast.text}</span>
          </div>
          <button
            type="button"
            aria-label="Dismiss message"
            onClick={() => setToast(null)}
            className="cursor-pointer"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Featured Direct Real-Time Integrations: WhatsApp Direct + Gmail Live Sync */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="p-5 rounded-3xl bg-[#FFFDF9] border-2 border-[#25D366]/35 shadow-xs flex flex-col justify-between gap-4">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-3">
              <AppIconBadge appId="whatsapp" size="lg" />
              <div>
                <div className="flex items-center gap-2">
                  <h3 className="text-base font-display font-bold text-[#16161D]">WhatsApp Direct</h3>
                  <span className="px-2 py-0.5 rounded-md text-[10px] font-bold bg-emerald-100 text-emerald-800">
                    No Meta App Needed
                  </span>
                </div>
                <p className="text-xs text-[#6F6C7A] mt-0.5">
                  {whatsappConnected
                    ? `Linked (+${whatsappPhone || 'Active'}) · Real-time messages syncing automatically`
                    : 'Link directly via QR code or 8-digit pairing code in 10 seconds.'}
                </p>
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            <button
              type="button"
              onClick={onOpenWhatsapp}
              className="flex-1 py-2.5 px-4 rounded-xl bg-[#25D366] hover:bg-[#1FB859] text-white text-xs font-semibold flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
            >
              {whatsappConnected ? 'Manage WhatsApp Link' : 'Connect WhatsApp Directly'}
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => void handleSendTestAlert('whatsapp')}
              disabled={busyAppId === 'test_whatsapp'}
              className="py-2.5 px-3.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] hover:border-[#25D366] text-xs font-semibold text-[#16161D] flex items-center gap-1.5 cursor-pointer"
            >
              <Zap className="w-3.5 h-3.5 text-[#25D366]" />
              Test Alert
            </button>
          </div>
        </div>

        <div className="p-5 rounded-3xl bg-[#FFFDF9] border-2 border-[#EA4335]/30 shadow-xs flex flex-col justify-between gap-4">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-3">
              <AppIconBadge appId="gmail" size="lg" />
              <div>
                <div className="flex items-center gap-2">
                  <h3 className="text-base font-display font-bold text-[#16161D]">Gmail Live Sync</h3>
                  <span className="px-2 py-0.5 rounded-md text-[10px] font-bold bg-rose-100 text-rose-800">
                    Auto Sync + Inbox
                  </span>
                </div>
                <p className="text-xs text-[#6F6C7A] mt-0.5">
                  {gmailConnected
                    ? `Connected (${gmailEmail || 'Gmail'}) · Automated inbox sync & management active`
                    : 'Sign in with Google for automated email alerts and streamlined inbox triage.'}
                </p>
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            <button
              type="button"
              onClick={onOpenGmail}
              className="flex-1 py-2.5 px-4 rounded-xl bg-[#EA4335] hover:bg-[#D33426] text-white text-xs font-semibold flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
            >
              {gmailConnected ? 'Open Gmail Inbox Manager' : 'Connect Gmail with Google'}
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
            <a
              href="https://mail.google.com"
              target="_blank"
              rel="noopener noreferrer"
              className="py-2.5 px-3.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] hover:border-[#EA4335] text-xs font-semibold text-[#16161D] flex items-center gap-1.5"
            >
              Open Web
              <ExternalLink className="w-3 h-3" />
            </a>
          </div>
        </div>
      </div>

      {/* Search & Category Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-1.5 flex-wrap">
          <button
            type="button"
            onClick={() => setSelectedCategory('All')}
            className={`px-3 py-1.5 rounded-xl text-xs font-semibold transition-all cursor-pointer ${
              selectedCategory === 'All'
                ? 'bg-[#16161D] text-[#FAF6F0]'
                : 'bg-[#FFFDF9] border border-[#E5DDD0] text-[#464451] hover:border-[#D9468F]'
            }`}
          >
            All Apps ({APP_CATALOG.length})
          </button>
          {APP_CATEGORIES.map((cat) => (
            <button
              key={cat}
              type="button"
              onClick={() => setSelectedCategory(cat)}
              className={`px-3 py-1.5 rounded-xl text-xs font-semibold transition-all cursor-pointer ${
                selectedCategory === cat
                  ? 'bg-[#16161D] text-[#FAF6F0]'
                  : 'bg-[#FFFDF9] border border-[#E5DDD0] text-[#464451] hover:border-[#D9468F]'
              }`}
            >
              {cat}
            </button>
          ))}
        </div>

        <div className="relative">
          <Search className="w-3.5 h-3.5 text-[#6F6C7A] absolute left-3 top-2.5" />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search apps..."
            aria-label="Search app catalog"
            className="pl-8 pr-3 py-1.5 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] text-xs text-[#16161D] focus:outline-none focus:border-[#D9468F] w-56"
          />
        </div>
      </div>

      {/* Catalog Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-4">
        {filteredApps.map((app) => {
          const modeInfo = getAppConnectionMode(app);
          const existingConn = getConnectionForApp(app.id);
          const isSpecialConnected =
            (app.id === 'whatsapp' && whatsappConnected) ||
            (app.id === 'gmail' && gmailConnected) ||
            (app.id === 'telegram' && telegramConnected) ||
            (app.id === 'instagram' && instagramConnected);
          const isConnected = isSpecialConnected || Boolean(existingConn);
          const isEnabled = isSpecialConnected || Boolean(existingConn?.enabled);

          return (
            <div
              key={app.id}
              className="rounded-2xl bg-[#FFFDF9] border border-[#E5DDD0] hover:border-[#D8B4C8] p-4 flex flex-col justify-between gap-4 transition-all"
            >
              <div className="space-y-2.5">
                <div className="flex items-start justify-between gap-2.5">
                  <div className="flex items-center gap-3 min-w-0">
                    <AppIconBadge appId={app.id} size="md" />
                    <div className="min-w-0">
                      <div className="text-sm font-bold text-[#16161D] truncate">{app.name}</div>
                      <div className="text-[11px] text-[#6F6C7A]">
                        {app.category} · {modeInfo.badgeLabel}
                      </div>
                    </div>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded-md text-[10px] font-bold shrink-0 ${
                      isConnected && isEnabled
                        ? 'bg-emerald-100 text-emerald-800'
                        : isConnected
                        ? 'bg-amber-100 text-amber-800'
                        : 'bg-[#F2ECE2] text-[#6F6C7A]'
                    }`}
                  >
                    {isConnected && isEnabled
                      ? 'Live'
                      : isConnected
                      ? 'Paused'
                      : 'Available'}
                  </span>
                </div>
                <p className="text-xs text-[#464451] leading-relaxed line-clamp-2">
                  {app.description}
                </p>
                {existingConn && (
                  <div className="text-[11px] font-mono-tech text-[#6F6C7A] bg-[#FAF6F0] px-2.5 py-1.5 rounded-lg border border-[#EFE8DC] flex items-center justify-between">
                    <span>Alerts received: {existingConn.receivedCount}</span>
                    <span>Secret: {existingConn.secretMask}</span>
                  </div>
                )}
              </div>

              {/* Action Buttons — ALL wired end-to-end */}
              <div className="flex items-center gap-1.5 flex-wrap pt-1 border-t border-[#F2ECE2]">
                {app.id === 'whatsapp' ? (
                  <button
                    type="button"
                    onClick={onOpenWhatsapp}
                    className="flex-1 py-2 px-3 rounded-xl bg-[#25D366] hover:bg-[#1FB859] text-white text-xs font-semibold cursor-pointer"
                  >
                    {whatsappConnected ? 'Manage WhatsApp' : 'Connect Directly'}
                  </button>
                ) : app.id === 'gmail' ? (
                  <button
                    type="button"
                    onClick={onOpenGmail}
                    className="flex-1 py-2 px-3 rounded-xl bg-[#EA4335] hover:bg-[#D33426] text-white text-xs font-semibold cursor-pointer"
                  >
                    {gmailConnected ? 'Manage Gmail' : 'Connect Gmail'}
                  </button>
                ) : !existingConn ? (
                  <button
                    type="button"
                    onClick={() => handleOpenConnectModal(app)}
                    className="flex-1 py-2 px-3 rounded-xl bg-[#16161D] hover:bg-[#2A2A35] text-[#FAF6F0] text-xs font-semibold flex items-center justify-center gap-1.5 cursor-pointer"
                  >
                    <Plug className="w-3.5 h-3.5" />
                    Connect
                  </button>
                ) : (
                  <>
                    <button
                      type="button"
                      onClick={() => void handleSendTestAlert(app.id, existingConn.id)}
                      disabled={busyAppId === `test_${app.id}`}
                      className="flex-1 py-2 px-2.5 rounded-xl bg-[#FCECF4] hover:bg-[#F7D7E8] text-[#9A1E5B] text-xs font-semibold flex items-center justify-center gap-1 cursor-pointer"
                    >
                      <Zap className="w-3.5 h-3.5" />
                      {busyAppId === `test_${app.id}` ? 'Sending...' : 'Test Alert'}
                    </button>
                    <button
                      type="button"
                      aria-label={existingConn.enabled ? `Pause ${app.name}` : `Resume ${app.name}`}
                      onClick={() => void handleToggleEnabled(existingConn)}
                      disabled={busyAppId === `toggle_${existingConn.id}`}
                      className="p-2 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-[#464451] hover:border-[#D9468F] cursor-pointer"
                    >
                      {existingConn.enabled ? (
                        <Pause className="w-3.5 h-3.5" />
                      ) : (
                        <Play className="w-3.5 h-3.5" />
                      )}
                    </button>
                    <button
                      type="button"
                      aria-label={`Disconnect ${app.name}`}
                      onClick={() => void handleDisconnect(existingConn)}
                      disabled={busyAppId === `del_${existingConn.id}`}
                      className="p-2 rounded-xl bg-[#FAF6F0] border border-rose-200 text-rose-700 hover:bg-rose-50 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </>
                )}

                {app.id === 'telegram' && onOpenTelegram && (
                  <button
                    type="button"
                    onClick={onOpenTelegram}
                    className="py-2 px-3 rounded-xl bg-[#26A5E4] hover:bg-[#1D91CA] text-white text-xs font-semibold flex items-center justify-center gap-1 cursor-pointer"
                    title={
                      telegramBotUsername
                        ? `Connected as @${telegramBotUsername}`
                        : 'Open Telegram Live Inbox'
                    }
                  >
                    <Radio className="w-3.5 h-3.5" />
                    Live Inbox
                  </button>
                )}

                {app.id === 'instagram' && onOpenInstagram && (
                  <button
                    type="button"
                    onClick={onOpenInstagram}
                    className="py-2 px-3 rounded-xl bg-gradient-to-r from-[#D9468F] to-[#E4405F] hover:opacity-95 text-white text-xs font-semibold flex items-center justify-center gap-1 cursor-pointer"
                    title="Open Read-Only Instagram Inbox & Unknown-Sender Threat Protection"
                  >
                    <Radio className="w-3.5 h-3.5" />
                    Instagram Inbox
                    {instagramUnreadCount > 0 ? ` (${instagramUnreadCount})` : ''}
                  </button>
                )}

                <a
                  href={app.webUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  aria-label={`Open ${app.name} web`}
                  className="p-2 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-[#6F6C7A] hover:text-[#16161D]"
                >
                  <ExternalLink className="w-3.5 h-3.5" />
                </a>
              </div>
            </div>
          );
        })}
      </div>

      {/* Seamless Connection Setup Modal */}
      {modalApp && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#16161D]/60 backdrop-blur-xs p-4 overflow-y-auto"
          role="dialog"
          aria-modal="true"
          aria-labelledby="connect-modal-title"
        >
          <div className="w-full max-w-lg rounded-3xl bg-[#FFFDF9] border border-[#E5DDD0] shadow-2xl overflow-hidden my-auto">
            <div className="px-6 py-5 bg-[#FAF6F0] border-b border-[#E5DDD0] flex items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <button
                  type="button"
                  onClick={() => {
                    if (createdSecret) {
                      setCreatedSecret(null);
                    } else {
                      setModalApp(null);
                    }
                  }}
                  aria-label={createdSecret ? 'Back to setup form' : 'Back to App Catalog'}
                  className="p-1.5 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] hover:border-[#D9468F] text-[#16161D] cursor-pointer"
                >
                  <ArrowLeft className="w-4 h-4" />
                </button>
                <AppIconBadge appId={modalApp.id} size="md" />
                <div>
                  <h4 id="connect-modal-title" className="text-base font-display font-bold text-[#16161D]">
                    Connect {modalApp.name}
                  </h4>
                  <p className="text-xs text-[#6F6C7A]">
                    Instant encrypted real-time alert stream into AegisNotify
                  </p>
                </div>
              </div>
              <button
                type="button"
                aria-label="Close modal"
                onClick={() => setModalApp(null)}
                className="p-1.5 rounded-lg text-[#6F6C7A] hover:text-[#16161D] cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-6 space-y-4">
              {!createdSecret ? (
                <form onSubmit={handleCreateConnection} className="space-y-4">
                  {modalApp.connectionType === 'launch-only' && (
                    <div className="p-3.5 rounded-2xl bg-[#FAF6F0] border border-[#E5DDD0] text-xs text-[#464451] leading-relaxed">
                      <strong className="text-[#16161D]">How {modalApp.name} connects:</strong> {modalApp.name} does not expose a direct personal notification API to web apps. Connecting creates a private HMAC-signed Aegis webhook URL so you can forward {modalApp.name} alerts via automation tools (IFTTT, Zapier, Make, or Android/iOS Shortcuts), send live test alerts, and quick-launch {modalApp.name}.
                    </div>
                  )}
                  <div>
                    <label
                      htmlFor="conn-label-input"
                      className="block text-xs font-semibold text-[#464451] mb-1.5"
                    >
                      Connection Label
                    </label>
                    <input
                      id="conn-label-input"
                      type="text"
                      value={connLabel}
                      onChange={(e) => setConnLabel(e.target.value)}
                      placeholder={`${modalApp.name} Live Stream`}
                      className="w-full px-3.5 py-2.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-sm text-[#16161D] focus:outline-none focus:border-[#D9468F]"
                    />
                  </div>

                  {modalApp.connectionType === 'telegram' && (
                    <div className="space-y-3 p-4 rounded-2xl bg-[#FAF6F0] border border-[#E5DDD0]">
                      <div>
                        <label
                          htmlFor="tg-bot-token"
                          className="block text-xs font-semibold text-[#464451] mb-1"
                        >
                          Telegram Bot Token (Optional — leave blank for instant webhook stream)
                        </label>
                        <input
                          id="tg-bot-token"
                          type="password"
                          value={botToken}
                          onChange={(e) => setBotToken(e.target.value)}
                          placeholder="123456789:ABCdefGHIjklMNO..."
                          className="w-full px-3 py-2 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] text-xs font-mono-tech text-[#16161D] focus:outline-none focus:border-[#26A5E4]"
                        />
                      </div>
                      <label className="inline-flex items-center gap-2 text-xs text-[#464451] cursor-pointer">
                        <input
                          type="checkbox"
                          checked={registerTgWebhook}
                          onChange={(e) => setRegisterTgWebhook(e.target.checked)}
                          className="accent-[#26A5E4]"
                        />
                        Auto-register Telegram webhook when token is provided
                      </label>
                      {onOpenTelegram && (
                        <div className="pt-2 border-t border-[#EFE8DC] flex items-center justify-between gap-2 flex-wrap">
                          <span className="text-[11px] text-[#6F6C7A]">
                            Want live messages directly in the browser without webhooks?
                          </span>
                          <button
                            type="button"
                            onClick={() => {
                              setModalApp(null);
                              onOpenTelegram();
                            }}
                            className="px-3 py-1.5 rounded-xl bg-[#26A5E4] hover:bg-[#1D91CA] text-white text-[11px] font-semibold inline-flex items-center gap-1 cursor-pointer"
                          >
                            <Radio className="w-3 h-3" />
                            Open Telegram Live Inbox
                          </button>
                        </div>
                      )}
                    </div>
                  )}

                  {(modalApp.connectionType === 'discord' || modalApp.connectionType === 'slack') && (
                    <div>
                      <label
                        htmlFor="ext-webhook-url"
                        className="block text-xs font-semibold text-[#464451] mb-1.5"
                      >
                        Outbound {modalApp.name} Webhook URL (Optional)
                      </label>
                      <input
                        id="ext-webhook-url"
                        type="url"
                        value={externalWebhookUrl}
                        onChange={(e) => setExternalWebhookUrl(e.target.value)}
                        placeholder={
                          modalApp.connectionType === 'discord'
                            ? 'https://discord.com/api/webhooks/...'
                            : 'https://hooks.slack.com/services/...'
                        }
                        className="w-full px-3.5 py-2.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-xs font-mono-tech text-[#16161D] focus:outline-none focus:border-[#D9468F]"
                      />
                    </div>
                  )}

                  <div className="flex items-center justify-between gap-2.5 pt-2">
                    <button
                      type="button"
                      onClick={() => setModalApp(null)}
                      className="px-4 py-2.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] hover:border-[#D9468F] text-xs font-semibold text-[#16161D] flex items-center gap-1.5 cursor-pointer"
                    >
                      <ArrowLeft className="w-3.5 h-3.5" />
                      Back to Catalog
                    </button>
                    <button
                      type="submit"
                      disabled={busyAppId === modalApp.id}
                      className="px-5 py-2.5 rounded-xl bg-[#16161D] hover:bg-[#2A2A35] text-[#FAF6F0] text-xs font-semibold flex items-center gap-2 disabled:opacity-60 cursor-pointer"
                    >
                      <Plug className="w-3.5 h-3.5" />
                      {busyAppId === modalApp.id
                        ? 'Connecting...'
                        : `Connect ${modalApp.name} Now`}
                    </button>
                  </div>
                </form>
              ) : (
                <div className="space-y-4">
                  <div className="p-3.5 rounded-2xl bg-emerald-50 border border-emerald-200 text-xs text-emerald-900 flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                    <span>
                      <strong>{createdSecret.appName}</strong> is now connected! Use these details for external webhooks or click <strong>Send Live Test Alert</strong> right now.
                    </span>
                  </div>

                  <div className="space-y-3">
                    <div>
                      <div className="text-[11px] font-semibold uppercase tracking-wider text-[#6F6C7A] mb-1">
                        Live Signed Ingest URL
                      </div>
                      <div className="flex items-center gap-2">
                        <code className="flex-1 px-3 py-2 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-xs font-mono-tech text-[#16161D] truncate">
                          {createdSecret.ingestUrl}
                        </code>
                        <button
                          type="button"
                          onClick={() => copyText('url', createdSecret.ingestUrl)}
                          className="px-3 py-2 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-xs font-semibold text-[#16161D] flex items-center gap-1 cursor-pointer"
                        >
                          {copiedField === 'url' ? (
                            <Check className="w-3.5 h-3.5 text-emerald-600" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                          Copy
                        </button>
                      </div>
                    </div>

                    <div>
                      <div className="text-[11px] font-semibold uppercase tracking-wider text-[#6F6C7A] mb-1">
                        HMAC-SHA256 Signing Secret (Shown Once)
                      </div>
                      <div className="flex items-center gap-2">
                        <code className="flex-1 px-3 py-2 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-xs font-mono-tech text-[#16161D] truncate">
                          {createdSecret.secret}
                        </code>
                        <button
                          type="button"
                          onClick={() => copyText('secret', createdSecret.secret)}
                          className="px-3 py-2 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-xs font-semibold text-[#16161D] flex items-center gap-1 cursor-pointer"
                        >
                          {copiedField === 'secret' ? (
                            <Check className="w-3.5 h-3.5 text-emerald-600" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                          Copy
                        </button>
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center justify-between gap-2.5 pt-2">
                    <button
                      type="button"
                      onClick={() =>
                        void handleSendTestAlert(createdSecret.appId, createdSecret.connectionId)
                      }
                      className="px-4 py-2.5 rounded-xl bg-[#D9468F] hover:bg-[#B52A70] text-white text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
                    >
                      <Zap className="w-3.5 h-3.5" />
                      Send Live Test Alert
                    </button>
                    <button
                      type="button"
                      onClick={() => setModalApp(null)}
                      className="px-4 py-2.5 rounded-xl bg-[#16161D] text-[#FAF6F0] text-xs font-semibold cursor-pointer"
                    >
                      Done
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
