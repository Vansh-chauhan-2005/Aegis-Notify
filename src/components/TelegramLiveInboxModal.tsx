'use client';

/**
 * Telegram Live Inbox Panel (responsive modal)
 *
 * Reuses AegisNotify's warm cream design tokens (#FFFDF9, #FAF6F0, #E5DDD0, #16161D, #D9468F)
 * and existing AppIconBadge component. Connects directly to the official Telegram Bot API
 * via `telegramLiveStore` (getMe -> deleteWebhook -> getUpdates long polling) while routing
 * every message through AegisNotify's existing priority scoring and deduplication engines.
 */

import React, { useEffect, useState } from 'react';
import {
  X,
  Radio,
  Play,
  Square,
  Trash2,
  Send,
  ShieldAlert,
  ChevronDown,
  ChevronUp,
  CheckCircle2,
  AlertCircle,
  Sparkles,
  Copy,
  MessageSquare,
  Unplug,
  Loader2,
  Lock,
  Activity,
} from 'lucide-react';
import AppIconBadge from './AppIconBadge.js';
import {
  telegramLiveStore,
  useTelegramLiveStore,
} from '../lib/integrations/telegramLiveStore.js';
import type { TelegramSampleKind } from '../lib/integrations/telegramAlertAdapter.js';

interface TelegramLiveInboxModalProps {
  isOpen: boolean;
  onClose: () => void;
}

function formatClockTime(iso: string | null): string {
  if (!iso) return 'Not checked yet';
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return 'Not checked yet';
  return dt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export default function TelegramLiveInboxModal({
  isOpen,
  onClose,
}: TelegramLiveInboxModalProps) {
  const tg = useTelegramLiveStore();
  const [tokenInput, setTokenInput] = useState('');
  const [rememberOnDevice, setRememberOnDevice] = useState(false);
  const [selectedChatId, setSelectedChatId] = useState('');
  const [replyText, setReplyText] = useState('');
  const [howItWorksOpen, setHowItWorksOpen] = useState(false);
  const [busyDemo, setBusyDemo] = useState<TelegramSampleKind | null>(null);

  // Restore remembered token once if user previously opted in via "Remember on this device"
  useEffect(() => {
    if (!isOpen) return;
    if (tg.status === 'disconnected' && telegramLiveStore.getStoredToken()) {
      void telegramLiveStore.restoreRememberedConnection();
    }
  }, [isOpen, tg.status]);

  // Keep reply chat selector synced to chats that have actually messaged the bot
  useEffect(() => {
    if (tg.knownChats.length === 0) {
      setSelectedChatId('');
      return;
    }
    if (!selectedChatId || !tg.knownChats.some((c) => c.chatId === selectedChatId)) {
      setSelectedChatId(tg.knownChats[0].chatId);
    }
  }, [tg.knownChats, selectedChatId]);

  if (!isOpen) return null;

  const isConnected = tg.status === 'connected';
  const isConnecting = tg.status === 'connecting';

  const handleConnectSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const ok = await telegramLiveStore.connect(tokenInput, rememberOnDevice);
    if (ok) {
      // Clear raw input immediately after connecting so the full token is not left in DOM state
      setTokenInput('');
    }
  };

  const handleTogglePolling = () => {
    if (tg.isPolling) {
      telegramLiveStore.stopPolling();
    } else {
      telegramLiveStore.startPolling();
    }
  };

  const handleDemoSample = async (kind: TelegramSampleKind) => {
    setBusyDemo(kind);
    try {
      await telegramLiveStore.injectDemoMessage(kind);
    } finally {
      setBusyDemo(null);
    }
  };

  const handleSendReply = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedChatId || !replyText.trim()) return;
    const ok = await telegramLiveStore.sendReply(selectedChatId, replyText);
    if (ok) {
      setReplyText('');
    }
  };

  const selectedChat = tg.knownChats.find((c) => c.chatId === selectedChatId) || null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#16161D]/60 backdrop-blur-xs p-2 sm:p-4 overflow-y-auto"
      role="dialog"
      aria-modal="true"
      aria-labelledby="telegram-live-inbox-title"
    >
      <div className="w-full max-w-4xl max-h-[92vh] rounded-3xl bg-[#FFFDF9] border border-[#E5DDD0] shadow-2xl flex flex-col overflow-hidden my-auto">
        {/* Header & Live Connection Status */}
        <div className="px-4 sm:px-6 py-4 bg-[#FAF6F0] border-b border-[#E5DDD0] flex flex-wrap items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <AppIconBadge appId="telegram" size="md" />
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <h2
                  id="telegram-live-inbox-title"
                  className="text-base sm:text-lg font-display font-bold text-[#16161D]"
                >
                  Telegram Live Inbox
                </h2>
                <span
                  className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-bold ${
                    isConnected
                      ? 'bg-emerald-100 text-emerald-800'
                      : isConnecting
                      ? 'bg-amber-100 text-amber-800'
                      : 'bg-[#EFE8DC] text-[#6F6C7A]'
                  }`}
                >
                  <span
                    className={`w-1.5 h-1.5 rounded-full ${
                      isConnected
                        ? 'bg-emerald-500 animate-pulse'
                        : isConnecting
                        ? 'bg-amber-500 animate-pulse'
                        : 'bg-[#9E97A6]'
                    }`}
                  />
                  {isConnected ? 'Connected' : isConnecting ? 'Connecting...' : 'Disconnected'}
                </span>
              </div>
              <div className="text-xs text-[#6F6C7A] flex items-center gap-2 flex-wrap mt-0.5">
                {tg.bot ? (
                  <>
                    <span className="font-semibold text-[#16161D]">{tg.bot.first_name}</span>
                    {tg.bot.username && (
                      <span className="font-mono-tech text-[#26A5E4]">@{tg.bot.username}</span>
                    )}
                    {tg.maskedToken && (
                      <span className="font-mono-tech text-[11px] text-[#6F6C7A]">
                        · Token {tg.maskedToken}
                      </span>
                    )}
                  </>
                ) : (
                  <span>Connect your Telegram bot token via Bot API long polling or try offline demos below.</span>
                )}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            {isConnected && (
              <>
                <button
                  type="button"
                  onClick={handleTogglePolling}
                  className={`px-3 py-1.5 rounded-xl text-xs font-semibold flex items-center gap-1.5 transition-colors cursor-pointer ${
                    tg.isPolling
                      ? 'bg-amber-100 hover:bg-amber-200 text-amber-900'
                      : 'bg-emerald-600 hover:bg-emerald-700 text-white'
                  }`}
                >
                  {tg.isPolling ? (
                    <>
                      <Square className="w-3 h-3" />
                      Stop polling
                    </>
                  ) : (
                    <>
                      <Play className="w-3 h-3" />
                      Start polling
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => telegramLiveStore.disconnect()}
                  className="px-3 py-1.5 rounded-xl bg-[#FFFDF9] border border-rose-200 hover:bg-rose-50 text-rose-700 text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
                >
                  <Unplug className="w-3.5 h-3.5" />
                  Disconnect
                </button>
              </>
            )}
            <button
              type="button"
              aria-label="Close Telegram Live Inbox"
              onClick={onClose}
              className="p-2 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] text-[#6F6C7A] hover:text-[#16161D] hover:border-[#D9468F] cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 overflow-y-auto p-4 sm:p-6 space-y-5">
          {/* Status Strip (Last Checked + Polling Indicator) */}
          <div className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 rounded-2xl bg-[#FAF6F0] border border-[#EFE8DC] text-xs">
            <div className="flex items-center gap-2 text-[#464451]">
              <Radio
                className={`w-3.5 h-3.5 ${
                  tg.isPolling ? 'text-emerald-600 animate-pulse' : 'text-[#6F6C7A]'
                }`}
              />
              <span>
                {tg.isPolling
                  ? 'Long polling active (getUpdates · timeout=25s)'
                  : isConnected
                  ? 'Connected · Polling paused'
                  : 'Waiting for bot token · Offline demo helpers ready'}
              </span>
            </div>
            <div className="font-mono-tech text-[11px] text-[#6F6C7A]">
              Last checked: <span className="text-[#16161D]">{formatClockTime(tg.lastCheckedAt)}</span>
            </div>
          </div>

          {/* Error Banner */}
          {tg.errorMessage && (
            <div
              role="alert"
              className="p-3.5 rounded-2xl bg-rose-50 border border-rose-200 text-xs text-rose-900 flex items-start gap-2.5"
            >
              <AlertCircle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
              <div className="space-y-0.5">
                <div className="font-semibold">{tg.errorMessage}</div>
                {tg.retryDelayMs && (
                  <div className="text-[11px] text-rose-700 font-mono-tech">
                    Automatic retry with backoff in {Math.round(tg.retryDelayMs / 1000)}s...
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Connect Form (visible when disconnected or errored without bot profile) */}
          {!isConnected && (
            <form
              onSubmit={handleConnectSubmit}
              className="p-4 sm:p-5 rounded-2xl bg-[#FAF6F0] border border-[#E5DDD0] space-y-3.5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label
                  htmlFor="telegram-live-token-input"
                  className="text-xs font-bold text-[#16161D]"
                >
                  Paste Telegram Bot Token (from @BotFather)
                </label>
                <span className="text-[11px] text-[#6F6C7A] inline-flex items-center gap-1">
                  <Lock className="w-3 h-3 text-[#26A5E4]" />
                  Kept in memory by default
                </span>
              </div>

              <div className="flex flex-col sm:flex-row gap-2.5">
                <input
                  id="telegram-live-token-input"
                  type="password"
                  value={tokenInput}
                  onChange={(e) => setTokenInput(e.target.value)}
                  placeholder="123456789:ABCdefGHIjklMNOpqrSTUvwxYZ..."
                  autoComplete="off"
                  className="flex-1 px-3.5 py-2.5 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] text-xs font-mono-tech text-[#16161D] focus:outline-none focus:border-[#26A5E4]"
                />
                <button
                  type="submit"
                  disabled={isConnecting}
                  className="px-5 py-2.5 rounded-xl bg-[#26A5E4] hover:bg-[#1D91CA] disabled:opacity-60 text-white text-xs font-semibold flex items-center justify-center gap-1.5 cursor-pointer shrink-0"
                >
                  {isConnecting ? (
                    <>
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      Connecting...
                    </>
                  ) : (
                    <>
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      Connect Bot
                    </>
                  )}
                </button>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
                <label className="inline-flex items-center gap-2 text-xs text-[#464451] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={rememberOnDevice}
                    onChange={(e) => setRememberOnDevice(e.target.checked)}
                    className="accent-[#26A5E4]"
                  />
                  Remember on this device (stores token in localStorage)
                </label>
              </div>

              <p className="text-[11px] text-[#6F6C7A] bg-[#FFFDF9] border border-[#EFE8DC] rounded-xl px-3 py-2 flex items-start gap-2">
                <ShieldAlert className="w-3.5 h-3.5 text-amber-600 shrink-0 mt-0.5" />
                <span>
                  For production, move the token to a backend server so it is not exposed in the browser.
                </span>
              </p>
            </form>
          )}

          {/* Security Note Reminder when Connected */}
          {isConnected && (
            <p className="text-[11px] text-[#6F6C7A] bg-[#FAF6F0] border border-[#EFE8DC] rounded-xl px-3 py-2 flex items-center gap-2">
              <ShieldAlert className="w-3.5 h-3.5 text-amber-600 shrink-0" />
              <span>
                For production, move the token to a backend server so it is not exposed in the browser.
              </span>
            </p>
          )}

          {/* Offline Demo Helpers */}
          <div className="p-4 rounded-2xl bg-[#FFFDF9] border border-[#E5DDD0] space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-bold text-[#16161D]">
                <Sparkles className="w-3.5 h-3.5 text-[#D9468F]" />
                Demo & Offline Pipeline Helpers
              </div>
              <span className="text-[11px] text-[#6F6C7A]">
                Runs through AegisNotify&apos;s real priority scoring &amp; dedup offline
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => void handleDemoSample('test')}
                disabled={busyDemo !== null}
                className="px-3 py-1.5 rounded-xl bg-[#16161D] hover:bg-[#2A2A35] text-[#FAF6F0] text-xs font-semibold cursor-pointer"
              >
                Send test message
              </button>
              <button
                type="button"
                onClick={() => void handleDemoSample('urgent')}
                disabled={busyDemo !== null}
                className="px-3 py-1.5 rounded-xl bg-rose-50 border border-rose-200 hover:bg-rose-100 text-rose-800 text-xs font-semibold cursor-pointer"
              >
                Sample: Urgent
              </button>
              <button
                type="button"
                onClick={() => void handleDemoSample('normal')}
                disabled={busyDemo !== null}
                className="px-3 py-1.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] hover:border-[#D9468F] text-[#16161D] text-xs font-semibold cursor-pointer"
              >
                Sample: Normal
              </button>
              <button
                type="button"
                onClick={() => void handleDemoSample('duplicate')}
                disabled={busyDemo !== null}
                className="px-3 py-1.5 rounded-xl bg-amber-50 border border-amber-200 hover:bg-amber-100 text-amber-900 text-xs font-semibold inline-flex items-center gap-1 cursor-pointer"
              >
                <Copy className="w-3 h-3" />
                Sample: Duplicate of previous
              </button>
            </div>
          </div>

          {/* Live Message List */}
          <div className="rounded-2xl bg-[#FFFDF9] border border-[#E5DDD0] overflow-hidden">
            <div className="px-4 py-3 bg-[#FAF6F0] border-b border-[#EFE8DC] flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <MessageSquare className="w-4 h-4 text-[#26A5E4]" />
                <span className="text-xs font-bold text-[#16161D]">
                  Live Messages ({tg.messages.length})
                </span>
              </div>
              <button
                type="button"
                onClick={() => telegramLiveStore.clearView()}
                disabled={tg.messages.length === 0}
                className="px-2.5 py-1 rounded-lg bg-[#FFFDF9] border border-[#E5DDD0] hover:border-[#D9468F] disabled:opacity-40 text-[11px] font-semibold text-[#464451] inline-flex items-center gap-1 cursor-pointer"
              >
                <Trash2 className="w-3 h-3" />
                Clear view
              </button>
            </div>

            {tg.messages.length === 0 ? (
              <div className="p-8 sm:p-10 text-center space-y-2">
                <MessageSquare className="w-8 h-8 text-[#C9BFB0] mx-auto" />
                <p className="text-sm font-semibold text-[#16161D]">
                  Send a message to your bot in Telegram and it will appear here.
                </p>
                <p className="text-xs text-[#6F6C7A] max-w-md mx-auto">
                  Supports text messages, photo &amp; document captions, and channel posts. You can also click any offline demo button above to preview scoring and deduplication immediately.
                </p>
              </div>
            ) : (
              <div className="divide-y divide-[#EFE8DC] max-h-80 overflow-y-auto">
                {tg.messages.map((msg) => (
                  <div
                    key={msg.id}
                    className={`p-3.5 sm:px-4 space-y-1.5 transition-colors ${
                      msg.isNew ? 'bg-[#26A5E4]/[0.04]' : 'bg-[#FFFDF9]'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5 flex-wrap min-w-0">
                        <span className="text-xs font-bold text-[#16161D]">
                          {msg.senderName}
                        </span>
                        {msg.senderUsername && (
                          <span className="text-[11px] font-mono-tech text-[#6F6C7A]">
                            {msg.senderUsername}
                          </span>
                        )}
                        <span className="px-2 py-0.5 rounded-md text-[10px] font-semibold bg-[#FAF6F0] border border-[#E5DDD0] text-[#464451]">
                          {msg.chatName} · {msg.chatType}
                        </span>
                        {msg.isNew && (
                          <span className="px-1.5 py-0.5 rounded-md text-[10px] font-bold bg-[#26A5E4]/15 text-[#1474A4]">
                            New
                          </span>
                        )}
                        {msg.isSample && (
                          <span className="px-1.5 py-0.5 rounded-md text-[10px] font-bold bg-[#FCECF4] text-[#9A1E5B]">
                            Sample
                          </span>
                        )}
                      </div>

                      <div className="flex items-center gap-1.5 flex-wrap shrink-0">
                        {/* Priority Score & Level from existing AegisNotify priority engine */}
                        <span
                          className={`px-2 py-0.5 rounded-md text-[10px] font-bold font-mono-tech ${
                            msg.priorityLabel === 'CRITICAL'
                              ? 'bg-rose-100 text-rose-800'
                              : msg.priorityLabel === 'HIGH'
                              ? 'bg-amber-100 text-amber-900'
                              : msg.priorityLabel === 'LOW'
                              ? 'bg-slate-100 text-slate-600'
                              : 'bg-[#F2ECE2] text-[#464451]'
                          }`}
                        >
                          Score {msg.priorityScore} · {msg.priorityLabel}
                        </span>

                        {/* Duplicate badge from existing AegisNotify dedup pipeline */}
                        {msg.isDuplicate && (
                          <span
                            title={msg.dedupWhy}
                            className="px-2 py-0.5 rounded-md text-[10px] font-bold bg-amber-100 border border-amber-300 text-amber-900"
                          >
                            Duplicate
                          </span>
                        )}

                        <span className="text-[11px] font-mono-tech text-[#6F6C7A]">
                          {formatClockTime(msg.receivedAt)}
                        </span>
                      </div>
                    </div>

                    <p className="text-xs text-[#16161D] leading-relaxed break-words">
                      {msg.text}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Send Reply Box — ONLY enabled for chats that have messaged the bot */}
          <form
            onSubmit={handleSendReply}
            className="p-4 rounded-2xl bg-[#FAF6F0] border border-[#E5DDD0] space-y-2.5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label htmlFor="tg-reply-chat-select" className="text-xs font-bold text-[#16161D]">
                Send Reply via Telegram Bot API
              </label>
              <span className="text-[11px] text-[#6F6C7A]">
                {tg.knownChats.length > 0
                  ? `${tg.knownChats.length} chat${tg.knownChats.length === 1 ? '' : 's'} have messaged your bot`
                  : 'Enabled once a chat messages your bot'}
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-12 gap-2">
              <select
                id="tg-reply-chat-select"
                value={selectedChatId}
                onChange={(e) => setSelectedChatId(e.target.value)}
                disabled={tg.knownChats.length === 0}
                aria-label="Select Telegram chat to reply to"
                className="sm:col-span-4 px-3 py-2 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] text-xs text-[#16161D] disabled:opacity-50 focus:outline-none focus:border-[#26A5E4]"
              >
                {tg.knownChats.length === 0 ? (
                  <option value="">No chats yet</option>
                ) : (
                  tg.knownChats.map((chat) => (
                    <option key={chat.chatId} value={chat.chatId}>
                      {chat.chatName} ({chat.chatType}
                      {chat.isSampleOnly ? ' · demo' : ''})
                    </option>
                  ))
                )}
              </select>

              <input
                type="text"
                value={replyText}
                onChange={(e) => setReplyText(e.target.value)}
                disabled={tg.knownChats.length === 0 || tg.sendingReply}
                placeholder={
                  selectedChat
                    ? `Reply to ${selectedChat.chatName}...`
                    : 'Waiting for an incoming chat first...'
                }
                aria-label="Reply message text"
                className="sm:col-span-6 px-3.5 py-2 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] text-xs text-[#16161D] disabled:opacity-50 focus:outline-none focus:border-[#26A5E4]"
              />

              <button
                type="submit"
                disabled={tg.knownChats.length === 0 || !replyText.trim() || tg.sendingReply}
                className="sm:col-span-2 px-3.5 py-2 rounded-xl bg-[#26A5E4] hover:bg-[#1D91CA] disabled:opacity-40 text-white text-xs font-semibold flex items-center justify-center gap-1.5 cursor-pointer"
              >
                <Send className="w-3.5 h-3.5" />
                {tg.sendingReply ? 'Sending...' : 'Reply'}
              </button>
            </div>

            {tg.replyFeedback && (
              <div
                className={`text-[11px] font-semibold ${
                  tg.replyFeedback.type === 'success' ? 'text-emerald-700' : 'text-rose-700'
                }`}
              >
                {tg.replyFeedback.text}
              </div>
            )}
          </form>

          {/* Collapsible "How it works" Panel (Diagram + Live Activity Log + Bot Scope Note) */}
          <div className="rounded-2xl bg-[#FFFDF9] border border-[#E5DDD0] overflow-hidden">
            <button
              type="button"
              aria-expanded={howItWorksOpen}
              onClick={() => setHowItWorksOpen((prev) => !prev)}
              className="w-full px-4 py-3 bg-[#FAF6F0] hover:bg-[#F3ECE0] flex items-center justify-between gap-2 text-left transition-colors cursor-pointer"
            >
              <span className="flex items-center gap-2 text-xs font-bold text-[#16161D]">
                <Activity className="w-4 h-4 text-[#D9468F]" />
                How it works &amp; Live Activity Log ({tg.activityLog.length})
              </span>
              {howItWorksOpen ? (
                <ChevronUp className="w-4 h-4 text-[#6F6C7A]" />
              ) : (
                <ChevronDown className="w-4 h-4 text-[#6F6C7A]" />
              )}
            </button>

            {howItWorksOpen && (
              <div className="p-4 space-y-4 border-t border-[#EFE8DC]">
                {/* Architecture Flow Diagram */}
                <div className="p-3.5 rounded-xl bg-[#FAF6F0] border border-[#EFE8DC] space-y-2">
                  <div className="text-[11px] font-bold uppercase tracking-wider text-[#6F6C7A]">
                    Message Pipeline Flow
                  </div>
                  <div className="overflow-x-auto pb-1">
                    <svg
                      viewBox="0 0 860 72"
                      className="w-full min-w-[620px] h-[68px]"
                      role="img"
                      aria-label="Telegram app to Telegram servers to Bot API getUpdates to AegisNotify to priority scoring and dedup to dashboard"
                    >
                      {[
                        { x: 6, w: 112, label: 'Telegram app', sub: 'User / Group' },
                        { x: 146, w: 122, label: 'Telegram servers', sub: 'Cloud queue' },
                        { x: 296, w: 132, label: 'Bot API', sub: 'getUpdates (25s)' },
                        { x: 456, w: 110, label: 'AegisNotify', sub: 'Live adapter' },
                        { x: 594, w: 134, label: 'Priority & Dedup', sub: 'Existing engine' },
                        { x: 756, w: 98, label: 'Dashboard', sub: 'Live Alerts' },
                      ].map((node, idx, arr) => (
                        <g key={node.label}>
                          <rect
                            x={node.x}
                            y={10}
                            width={node.w}
                            height={52}
                            rx={12}
                            fill="#FFFDF9"
                            stroke={idx === 2 ? '#26A5E4' : idx === 4 ? '#D9468F' : '#E5DDD0'}
                            strokeWidth={1.5}
                          />
                          <text
                            x={node.x + node.w / 2}
                            y={32}
                            textAnchor="middle"
                            fontSize="11"
                            fontWeight="700"
                            fill="#16161D"
                          >
                            {node.label}
                          </text>
                          <text
                            x={node.x + node.w / 2}
                            y={48}
                            textAnchor="middle"
                            fontSize="9.5"
                            fill="#6F6C7A"
                          >
                            {node.sub}
                          </text>
                          {idx < arr.length - 1 && (
                            <path
                              d={`M ${node.x + node.w + 4} 36 L ${arr[idx + 1].x - 6} 36 M ${arr[idx + 1].x - 11} 31 L ${arr[idx + 1].x - 5} 36 L ${arr[idx + 1].x - 11} 41`}
                              fill="none"
                              stroke="#9E97A6"
                              strokeWidth={1.5}
                              strokeLinecap="round"
                              strokeLinejoin="round"
                            />
                          )}
                        </g>
                      ))}
                    </svg>
                  </div>
                  <p className="text-[11px] font-mono-tech text-[#464451]">
                    Telegram app -&gt; Telegram servers -&gt; Bot API (getUpdates) -&gt; AegisNotify -&gt; priority scoring and dedup -&gt; dashboard
                  </p>
                </div>

                {/* Bot Visibility / Privacy Scope Note */}
                <div className="p-3 rounded-xl bg-[#FCECF4]/50 border border-[#F2C4DC] text-xs text-[#464451] leading-relaxed">
                  <strong className="text-[#16161D]">What a Telegram bot can see:</strong> A bot can only receive messages sent directly to it, or messages posted in groups and channels where the bot has been added (with group privacy settings allowing it). It cannot read your personal chats with other people.
                </div>

                {/* Live Activity Log */}
                <div className="space-y-1.5">
                  <div className="text-[11px] font-bold uppercase tracking-wider text-[#6F6C7A]">
                    Live Activity Log (tokens are always redacted)
                  </div>
                  {tg.activityLog.length === 0 ? (
                    <div className="p-3 rounded-xl bg-[#FAF6F0] border border-[#EFE8DC] text-xs text-[#6F6C7A] font-mono-tech">
                      No activity yet. Connect your bot or trigger a demo message to watch each pipeline step live.
                    </div>
                  ) : (
                    <div className="max-h-44 overflow-y-auto rounded-xl bg-[#16161D] text-[#FAF6F0] p-3 font-mono-tech text-[11px] space-y-1">
                      {tg.activityLog.map((entry) => (
                        <div key={entry.id} className="flex items-start gap-2">
                          <span className="text-[#9E97A6] shrink-0">
                            {formatClockTime(entry.timestamp)}
                          </span>
                          <span
                            className={
                              entry.level === 'error'
                                ? 'text-rose-400'
                                : entry.level === 'warn'
                                ? 'text-amber-300'
                                : entry.level === 'success'
                                ? 'text-emerald-400'
                                : 'text-[#E5DDD0]'
                            }
                          >
                            {entry.message}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
