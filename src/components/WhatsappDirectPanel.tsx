'use client';

import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  QrCode,
  Smartphone,
  RefreshCw,
  CheckCircle2,
  AlertCircle,
  Send,
  Unlink,
  Zap,
  MessageSquare,
  ShieldCheck,
  Bell,
} from 'lucide-react';
import AppIconBadge from './AppIconBadge.js';
import { safeReadJson } from '../lib/http/safeJson.js';

export interface WhatsappDirectSnapshot {
  status: 'disconnected' | 'connecting' | 'qr_ready' | 'pairing_code' | 'connected' | 'error';
  qrDataUrl: string | null;
  pairingCode: string | null;
  linkedPhone: string | null;
  linkedName: string | null;
  autoSyncEnabled: boolean;
  syncedCount: number;
  lastMessageAt: string | null;
  lastError: string | null;
  updatedAt: string;
  recentMessages: Array<{
    id: string;
    senderName: string;
    senderPhone: string;
    senderJid: string;
    text: string;
    timestampIso: string;
    isGroup: boolean;
    priority: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
    direction: 'inbound' | 'outbound';
  }>;
}

interface WhatsappDirectPanelProps {
  compact?: boolean;
  onAlertSynced?: () => void;
  onStatusChange?: (snapshot: WhatsappDirectSnapshot) => void;
}

export default function WhatsappDirectPanel({
  compact = false,
  onAlertSynced,
  onStatusChange,
}: WhatsappDirectPanelProps) {
  const [snapshot, setSnapshot] = useState<WhatsappDirectSnapshot | null>(null);
  const [linkMethod, setLinkMethod] = useState<'qr' | 'pairing'>('qr');
  const [pairingPhone, setPairingPhone] = useState('');
  const [loadingAction, setLoadingAction] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  // Send message form (when connected)
  const [sendToPhone, setSendToPhone] = useState('');
  const [sendText, setSendText] = useState('');
  const [confirmAction, setConfirmAction] = useState<
    | null
    | { type: 'disconnect' }
    | { type: 'send_message'; phone: string; text: string }
  >(null);

  const getToken = () =>
    typeof window !== 'undefined' ? window.localStorage.getItem('aegis_auth_token') || '' : '';

  const onStatusChangeRef = useRef(onStatusChange);
  useEffect(() => {
    onStatusChangeRef.current = onStatusChange;
  }, [onStatusChange]);

  const fetchStatus = useCallback(async () => {
    const token = getToken();
    if (!token) return;
    try {
      const res = await fetch('/api/v1/whatsapp/direct', {
        headers: { Authorization: `Bearer ${token}` },
      });
      const json = await safeReadJson(res);
      if (json?.success && json?.data) {
        setSnapshot(json.data);
        onStatusChangeRef.current?.(json.data);
      }
    } catch {
      // Non-fatal
    }
  }, []);

  useEffect(() => {
    void fetchStatus();
  }, [fetchStatus]);

  // Poll status while waiting for QR scan or pairing completion, or periodically when connected
  useEffect(() => {
    if (!snapshot) return;
    const isLinking =
      snapshot.status === 'connecting' ||
      snapshot.status === 'qr_ready' ||
      snapshot.status === 'pairing_code';
    const intervalMs = isLinking ? 2500 : snapshot.status === 'connected' ? 8000 : 0;
    if (!intervalMs) return;
    const timer = setInterval(() => {
      void fetchStatus();
    }, intervalMs);
    return () => clearInterval(timer);
  }, [snapshot?.status, fetchStatus]);

  const callDirectAction = async (payload: Record<string, any>, actionKey: string) => {
    setLoadingAction(actionKey);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const res = await fetch('/api/v1/whatsapp/direct', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${getToken()}`,
        },
        body: JSON.stringify(payload),
      });
      const json = await safeReadJson(res);
      if (!res.ok || !json?.success) {
        throw new Error(json?.message || 'WhatsApp request failed.');
      }
      const nextSnap = json.data?.snapshot || json.data;
      if (nextSnap && typeof nextSnap.status === 'string') {
        setSnapshot(nextSnap);
        onStatusChange?.(nextSnap);
      }
      setStatusMessage(json.message || 'Done.');
      if (payload.action === 'test_sync') {
        onAlertSynced?.();
      }
    } catch (err: any) {
      setErrorMessage(err?.message || 'Unable to complete WhatsApp direct action.');
    } finally {
      setLoadingAction(null);
    }
  };

  const handleGenerateQr = () => {
    void callDirectAction({ action: 'connect_qr', resetAuth: false }, 'connect_qr');
  };

  const handleRefreshQr = () => {
    void callDirectAction({ action: 'connect_qr', resetAuth: true }, 'connect_qr');
  };

  const handleRequestPairingCode = (e: React.FormEvent) => {
    e.preventDefault();
    if (!pairingPhone.trim()) {
      setErrorMessage('Enter your WhatsApp number including country code (e.g. 919876543210).');
      return;
    }
    void callDirectAction(
      { action: 'connect_pairing', phoneNumber: pairingPhone.trim(), resetAuth: true },
      'connect_pairing'
    );
  };

  const status = snapshot?.status || 'disconnected';
  const isConnected = status === 'connected';

  return (
    <div className="rounded-3xl bg-[#FFFDF9] border border-[#E5DDD0] shadow-xs overflow-hidden">
      {/* Header */}
      <div className="px-6 py-5 border-b border-[#EFE8DC] bg-[#FAF6F0]/80 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3.5">
          <AppIconBadge appId="whatsapp" size="lg" />
          <div>
            <div className="flex items-center gap-2.5 flex-wrap">
              <h3 className="text-lg font-display font-bold text-[#16161D]">
                WhatsApp Direct Live Link
              </h3>
              <span
                className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-semibold border ${
                  isConnected
                    ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                    : status === 'qr_ready' || status === 'pairing_code' || status === 'connecting'
                    ? 'bg-amber-50 text-amber-800 border-amber-200'
                    : 'bg-[#F2ECE2] text-[#464451] border-[#E5DDD0]'
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    isConnected
                      ? 'bg-emerald-500 animate-pulse'
                      : status === 'qr_ready' || status === 'pairing_code' || status === 'connecting'
                      ? 'bg-amber-500 animate-pulse'
                      : 'bg-[#6F6C7A]'
                  }`}
                />
                {isConnected
                  ? `Connected · +${snapshot?.linkedPhone || 'Device'}`
                  : status === 'qr_ready'
                  ? 'Scan QR to Link'
                  : status === 'pairing_code'
                  ? 'Enter Pairing Code'
                  : status === 'connecting'
                  ? 'Connecting...'
                  : 'Ready to Link'}
              </span>
            </div>
            <p className="text-xs text-[#6F6C7A] mt-0.5">
              Connect straight from your phone using Linked Devices — zero Meta Developer App or external webhooks required.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <label className="inline-flex items-center gap-2 px-3 py-2 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] text-xs font-semibold text-[#16161D] cursor-pointer">
            <input
              type="checkbox"
              checked={snapshot?.autoSyncEnabled ?? true}
              onChange={(e) =>
                void callDirectAction(
                  { action: 'toggle_autosync', enabled: e.target.checked },
                  'toggle_autosync'
                )
              }
              className="accent-[#25D366]"
            />
            Auto-Sync Incoming Alerts
          </label>
          <button
            type="button"
            onClick={() =>
              void callDirectAction(
                {
                  action: 'test_sync',
                  senderName: 'WhatsApp Live Sync',
                  text: 'Urgent verification: Direct WhatsApp messages are streaming into AegisNotify in real time.',
                },
                'test_sync'
              )
            }
            disabled={loadingAction === 'test_sync'}
            className="px-3.5 py-2 rounded-xl bg-[#25D366] hover:bg-[#1FB859] text-white text-xs font-semibold flex items-center gap-1.5 transition-colors disabled:opacity-60 cursor-pointer"
          >
            <Zap className="w-3.5 h-3.5" />
            {loadingAction === 'test_sync' ? 'Streaming...' : 'Send Live Test Alert'}
          </button>
        </div>
      </div>

      {/* Body */}
      <div className="p-6 space-y-5">
        {errorMessage && (
          <div className="p-3.5 rounded-2xl bg-rose-50 border border-rose-200 text-xs text-rose-800 flex items-start gap-2.5">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{errorMessage}</span>
          </div>
        )}

        {statusMessage && (
          <div className="p-3.5 rounded-2xl bg-emerald-50 border border-emerald-200 text-xs text-emerald-800 flex items-start gap-2.5">
            <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{statusMessage}</span>
          </div>
        )}

        {snapshot?.lastError && !isConnected && (
          <div className="p-3.5 rounded-2xl bg-amber-50 border border-amber-200 text-xs text-amber-900 flex items-start gap-2.5">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{snapshot.lastError}</span>
          </div>
        )}

        <div className={`grid grid-cols-1 ${compact ? '' : 'lg:grid-cols-12'} gap-6`}>
          {/* Left column: Direct Connection Controls */}
          <div className={`${compact ? '' : 'lg:col-span-6'} space-y-4`}>
            {!isConnected ? (
              <div className="p-5 rounded-2xl bg-[#FAF6F0] border border-[#E5DDD0] space-y-4">
                <div className="grid grid-cols-2 p-1 rounded-xl bg-[#EFE8DC] border border-[#E5DDD0]">
                  <button
                    type="button"
                    onClick={() => setLinkMethod('qr')}
                    className={`py-2 px-3 rounded-lg text-xs font-semibold flex items-center justify-center gap-1.5 transition-all cursor-pointer ${
                      linkMethod === 'qr'
                        ? 'bg-[#FFFDF9] text-[#16161D] shadow-xs'
                        : 'text-[#6F6C7A] hover:text-[#16161D]'
                    }`}
                  >
                    <QrCode className="w-3.5 h-3.5" />
                    Scan QR Code
                  </button>
                  <button
                    type="button"
                    onClick={() => setLinkMethod('pairing')}
                    className={`py-2 px-3 rounded-lg text-xs font-semibold flex items-center justify-center gap-1.5 transition-all cursor-pointer ${
                      linkMethod === 'pairing'
                        ? 'bg-[#FFFDF9] text-[#16161D] shadow-xs'
                        : 'text-[#6F6C7A] hover:text-[#16161D]'
                    }`}
                  >
                    <Smartphone className="w-3.5 h-3.5" />
                    8-Digit Phone Code
                  </button>
                </div>

                {linkMethod === 'qr' ? (
                  <div className="space-y-4">
                    <ol className="text-xs text-[#464451] space-y-1.5 list-decimal list-inside">
                      <li>Open <strong>WhatsApp</strong> on your phone.</li>
                      <li>Tap <strong>Settings / Menu → Linked Devices → Link a Device</strong>.</li>
                      <li>Point your camera at the QR code below to connect instantly.</li>
                    </ol>

                    {snapshot?.qrDataUrl ? (
                      <div className="flex flex-col items-center gap-3 p-4 rounded-2xl bg-white border border-[#E5DDD0]">
                        <img
                          src={snapshot.qrDataUrl}
                          alt="WhatsApp Direct Link QR Code"
                          className="w-56 h-56 rounded-xl border border-[#EFE8DC]"
                        />
                        <div className="flex items-center gap-2">
                          <span className="text-[11px] font-medium text-[#6F6C7A]">
                            Waiting for WhatsApp scan...
                          </span>
                          <button
                            type="button"
                            onClick={handleRefreshQr}
                            disabled={loadingAction === 'connect_qr'}
                            className="text-xs font-semibold text-[#D9468F] hover:underline flex items-center gap-1 cursor-pointer"
                          >
                            <RefreshCw className="w-3 h-3" />
                            New QR
                          </button>
                        </div>
                      </div>
                    ) : (
                      <button
                        type="button"
                        onClick={handleGenerateQr}
                        disabled={loadingAction === 'connect_qr'}
                        className="w-full py-3 px-4 rounded-xl bg-[#16161D] hover:bg-[#2A2A35] text-[#FAF6F0] text-sm font-semibold flex items-center justify-center gap-2 transition-colors disabled:opacity-60 cursor-pointer"
                      >
                        {loadingAction === 'connect_qr' ? (
                          <RefreshCw className="w-4 h-4 animate-spin" />
                        ) : (
                          <QrCode className="w-4 h-4" />
                        )}
                        {loadingAction === 'connect_qr'
                          ? 'Generating Direct WhatsApp QR...'
                          : 'Generate Direct WhatsApp QR Code'}
                      </button>
                    )}
                  </div>
                ) : (
                  <form onSubmit={handleRequestPairingCode} className="space-y-4">
                    <p className="text-xs text-[#464451]">
                      No second screen needed! Enter your WhatsApp number with country code (digits only, e.g. <span className="font-mono-tech font-semibold">919876543210</span>) and enter the 8-digit code in <strong>Linked Devices → Link with phone number</strong>.
                    </p>
                    <div>
                      <label
                        htmlFor="wa-pairing-phone"
                        className="block text-xs font-semibold text-[#464451] mb-1.5"
                      >
                        WhatsApp Phone Number (with country code)
                      </label>
                      <input
                        id="wa-pairing-phone"
                        type="tel"
                        value={pairingPhone}
                        onChange={(e) => setPairingPhone(e.target.value)}
                        placeholder="e.g. 919876543210 or 14155550199"
                        className="w-full px-3.5 py-2.5 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] text-sm font-mono-tech text-[#16161D] focus:outline-none focus:border-[#25D366]"
                      />
                    </div>
                    <button
                      type="submit"
                      disabled={loadingAction === 'connect_pairing'}
                      className="w-full py-3 px-4 rounded-xl bg-[#16161D] hover:bg-[#2A2A35] text-[#FAF6F0] text-sm font-semibold flex items-center justify-center gap-2 disabled:opacity-60 cursor-pointer"
                    >
                      {loadingAction === 'connect_pairing' ? (
                        <RefreshCw className="w-4 h-4 animate-spin" />
                      ) : (
                        <Smartphone className="w-4 h-4" />
                      )}
                      {loadingAction === 'connect_pairing'
                        ? 'Requesting 8-Digit Code...'
                        : 'Get 8-Digit Pairing Code'}
                    </button>

                    {snapshot?.pairingCode && (
                      <div className="p-4 rounded-2xl bg-white border border-emerald-200 text-center space-y-1.5">
                        <div className="text-[11px] font-semibold uppercase tracking-wider text-emerald-700">
                          Your WhatsApp Pairing Code
                        </div>
                        <div className="text-3xl font-mono-tech font-bold tracking-[0.2em] text-[#16161D]">
                          {snapshot.pairingCode}
                        </div>
                        <div className="text-[11px] text-[#6F6C7A]">
                          Enter this code in WhatsApp → Linked Devices → Link with phone number
                        </div>
                      </div>
                    )}
                  </form>
                )}
              </div>
            ) : (
              <div className="p-5 rounded-2xl bg-emerald-50/60 border border-emerald-200 space-y-4">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-center gap-2.5">
                    <ShieldCheck className="w-5 h-5 text-emerald-700 shrink-0" />
                    <div>
                      <div className="text-sm font-bold text-emerald-950">
                        {snapshot?.linkedName || 'WhatsApp Linked Device'}
                      </div>
                      <div className="text-xs font-mono-tech text-emerald-800">
                        +{snapshot?.linkedPhone || 'Active Session'} · Real-Time Stream Active
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setConfirmAction({ type: 'disconnect' })}
                    className="px-3 py-1.5 rounded-xl bg-white border border-rose-200 text-rose-700 hover:bg-rose-50 text-xs font-semibold flex items-center gap-1 cursor-pointer"
                  >
                    <Unlink className="w-3.5 h-3.5" />
                    Unlink
                  </button>
                </div>

                {/* Quick Send WhatsApp Message */}
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (!sendToPhone.trim() || !sendText.trim()) {
                      setErrorMessage('Enter both recipient phone number and message text.');
                      return;
                    }
                    setConfirmAction({
                      type: 'send_message',
                      phone: sendToPhone.trim(),
                      text: sendText.trim(),
                    });
                  }}
                  className="pt-3 border-t border-emerald-200/80 space-y-3"
                >
                  <div className="text-xs font-semibold text-emerald-950">
                    Send Direct WhatsApp Message
                  </div>
                  <input
                    type="tel"
                    value={sendToPhone}
                    onChange={(e) => setSendToPhone(e.target.value)}
                    placeholder="Recipient phone (e.g. 919876543210)"
                    className="w-full px-3 py-2 rounded-xl bg-white border border-emerald-200 text-xs font-mono-tech text-[#16161D] focus:outline-none focus:border-emerald-500"
                  />
                  <div className="flex gap-2">
                    <input
                      type="text"
                      value={sendText}
                      onChange={(e) => setSendText(e.target.value)}
                      placeholder="Type a WhatsApp message..."
                      className="flex-1 px-3 py-2 rounded-xl bg-white border border-emerald-200 text-xs text-[#16161D] focus:outline-none focus:border-emerald-500"
                    />
                    <button
                      type="submit"
                      disabled={loadingAction === 'send_message'}
                      className="px-3.5 py-2 rounded-xl bg-emerald-700 hover:bg-emerald-800 text-white text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
                    >
                      <Send className="w-3.5 h-3.5" />
                      Send
                    </button>
                  </div>
                </form>
              </div>
            )}
          </div>

          {/* Right column: Real-Time Synced Messages */}
          <div className={`${compact ? '' : 'lg:col-span-6'} flex flex-col`}>
            <div className="flex items-center justify-between mb-2.5">
              <div className="text-xs font-semibold uppercase tracking-wider text-[#6F6C7A] flex items-center gap-1.5">
                <MessageSquare className="w-3.5 h-3.5 text-[#25D366]" />
                Synced WhatsApp Alerts ({snapshot?.syncedCount ?? 0})
              </div>
              <button
                type="button"
                onClick={() => void fetchStatus()}
                className="text-xs font-semibold text-[#6F6C7A] hover:text-[#16161D] flex items-center gap-1 cursor-pointer"
              >
                <RefreshCw className="w-3 h-3" />
                Refresh
              </button>
            </div>

            <div className="flex-1 rounded-2xl bg-[#FAF6F0] border border-[#E5DDD0] p-3.5 space-y-2.5 min-h-[220px] max-h-[340px] overflow-y-auto">
              {!snapshot?.recentMessages || snapshot.recentMessages.length === 0 ? (
                <div className="h-full flex flex-col items-center justify-center text-center py-10 px-4 text-[#6F6C7A]">
                  <Bell className="w-7 h-7 text-[#C9BFB0] mb-2" />
                  <div className="text-sm font-semibold text-[#464451]">
                    No WhatsApp messages synced yet
                  </div>
                  <p className="text-xs mt-1 max-w-xs">
                    Scan the QR code (or click <strong>Send Live Test Alert</strong> above) to watch WhatsApp messages stream live into your Aegis feed.
                  </p>
                </div>
              ) : (
                snapshot.recentMessages.map((m) => (
                  <div
                    key={m.id}
                    className="p-3 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-bold text-[#16161D] truncate">
                        {m.direction === 'outbound' ? `To +${m.senderPhone}` : m.senderName}
                      </span>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <span
                          className={`px-2 py-0.5 rounded-md text-[10px] font-bold ${
                            m.priority === 'CRITICAL'
                              ? 'bg-rose-100 text-rose-800'
                              : m.priority === 'HIGH'
                              ? 'bg-amber-100 text-amber-800'
                              : 'bg-[#F2ECE2] text-[#464451]'
                          }`}
                        >
                          {m.priority}
                        </span>
                        <span className="text-[10px] font-mono-tech text-[#6F6C7A]">
                          {new Date(m.timestampIso).toLocaleTimeString([], {
                            hour: '2-digit',
                            minute: '2-digit',
                          })}
                        </span>
                      </div>
                    </div>
                    <p className="text-xs text-[#464451] leading-relaxed break-words">{m.text}</p>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Explicit Confirmation Dialog for Unlink / Outbound WhatsApp Send */}
      {confirmAction && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#16161D]/60 backdrop-blur-xs p-4"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-md rounded-2xl bg-[#FFFDF9] border border-[#E5DDD0] shadow-2xl p-6 space-y-4">
            <h4 className="text-base font-display font-bold text-[#16161D]">
              {confirmAction.type === 'disconnect'
                ? 'Unlink WhatsApp Device?'
                : 'Send WhatsApp Message?'}
            </h4>
            <p className="text-xs text-[#464451] leading-relaxed">
              {confirmAction.type === 'disconnect'
                ? 'This will log out AegisNotify from your WhatsApp Linked Devices and purge local WhatsApp session credentials.'
                : `Send "${confirmAction.text}" to +${confirmAction.phone} via your linked WhatsApp account?`}
            </p>
            <div className="flex items-center justify-end gap-2.5 pt-2">
              <button
                type="button"
                onClick={() => setConfirmAction(null)}
                className="px-4 py-2 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-xs font-semibold text-[#464451] hover:text-[#16161D] cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => {
                  const action = confirmAction;
                  setConfirmAction(null);
                  if (action.type === 'disconnect') {
                    void callDirectAction({ action: 'disconnect' }, 'disconnect');
                  } else {
                    void callDirectAction(
                      { action: 'send_message', recipientPhone: action.phone, text: action.text },
                      'send_message'
                    );
                    setSendText('');
                  }
                }}
                className={`px-4 py-2 rounded-xl text-xs font-semibold text-white cursor-pointer ${
                  confirmAction.type === 'disconnect'
                    ? 'bg-rose-600 hover:bg-rose-700'
                    : 'bg-[#25D366] hover:bg-[#1FB859]'
                }`}
              >
                {confirmAction.type === 'disconnect' ? 'Confirm Unlink' : 'Confirm Send'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
