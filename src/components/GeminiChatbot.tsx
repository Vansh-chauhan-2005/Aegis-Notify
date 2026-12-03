import React, { useState, useEffect, useRef } from 'react';
import {
  Send,
  Plus,
  Trash2,
  Bot,
  User as UserIcon,
  Sliders,
  Sparkles,
  Zap,
  Brain,
  AlertCircle,
  RefreshCw,
  MessageSquare,
  ShieldCheck,
  X,
} from 'lucide-react';
import {
  auth,
  onAuthStateChanged,
  subscribeChatThreads,
  subscribeChatMessages,
  createChatThreadInFirestore,
  updateChatThreadInFirestore,
  deleteChatThreadInFirestore,
  addChatMessageInFirestore,
  FirestoreChatThread,
  ChatRolePreset,
  GeminiChatModel,
} from '../lib/firebase/client.js';
import { recordSafeDiagnostic } from '../lib/diagnostics/safeDebugStore.js';
import { safeReadJson } from '../lib/http/safeJson.js';
import { ASSISTANT_MODELS } from '../lib/assistant/assistantModels.js';

interface ChatTurn {
  id: string;
  role: 'user' | 'model';
  text: string;
  model?: GeminiChatModel;
  isOfflineFallback?: boolean;
  createdAt: string;
}

export interface OptedInAlertForAi {
  id: string;
  title: string;
  body: string;
  sourceAppName: string;
  priority: string;
}

interface GeminiChatbotProps {
  optedInAlert?: OptedInAlertForAi | null;
  onClearOptedInAlert?: () => void;
}

const ROLE_PRESETS: Record<
  ChatRolePreset,
  {
    label: string;
    description: string;
    systemInstruction: string;
    defaultMode: 'standard' | 'deep' | 'fast';
  }
> = {
  sentinel_analyst: {
    label: 'Security Sentinel Analyst',
    description: 'Explains notification priorities, security alerts, and defensive actions',
    systemInstruction:
      'Focus on explaining notification priorities, security risks, and concrete defensive next steps inside AegisNotify.',
    defaultMode: 'deep',
  },
  incident_responder: {
    label: 'Incident Responder',
    description: 'Step-by-step containment, SLA escalation, and outage mitigation',
    systemInstruction:
      'Provide crisp, numbered incident containment steps, escalation checklists, and verification guidance.',
    defaultMode: 'standard',
  },
  policy_advisor: {
    label: 'Alert Policy Advisor',
    description: 'Guides priority rules, quiet hours, fallback channels, and deduplication',
    systemInstruction:
      'Guide the user on configuring AegisNotify priority thresholds, quiet hours, deduplication windows, and fallback channels.',
    defaultMode: 'standard',
  },
  fast_triage: {
    label: 'Fast Triage Assistant',
    description: 'Concise bullet summaries and quick settings help',
    systemInstruction:
      'Reply in concise bullet points under 120 words focused on immediate next actions.',
    defaultMode: 'fast',
  },
  custom: {
    label: 'Custom Focus',
    description: 'Add your own concise focus instructions',
    systemInstruction: 'Assist clearly and concisely with AegisNotify tasks.',
    defaultMode: 'standard',
  },
};

export default function GeminiChatbot({
  optedInAlert,
  onClearOptedInAlert,
}: GeminiChatbotProps) {
  const [authReady, setAuthReady] = useState(false);
  const [firebaseUid, setFirebaseUid] = useState<string | null>(() => auth.currentUser?.uid || null);
  const [threads, setThreads] = useState<FirestoreChatThread[]>([]);
  const [activeThreadId, setActiveThreadId] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatTurn[]>([]);
  const [inputText, setInputText] = useState('');
  const [rolePreset, setRolePreset] = useState<ChatRolePreset>('sentinel_analyst');
  const [systemInstruction, setSystemInstruction] = useState(
    ROLE_PRESETS.sentinel_analyst.systemInstruction
  );
  const [reasoningMode, setReasoningMode] = useState<'standard' | 'deep' | 'fast'>('standard');
  const [showSystemEditor, setShowSystemEditor] = useState(false);
  const [isSending, setIsSending] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [syncWarning, setSyncWarning] = useState<string | null>(null);
  const [availableModelsHint, setAvailableModelsHint] = useState<string[] | null>(null);
  const [lastResolvedModel, setLastResolvedModel] = useState<string | null>(null);

  const threadEndRef = useRef<HTMLDivElement | null>(null);

  const activeModel: GeminiChatModel =
    reasoningMode === 'fast'
      ? ASSISTANT_MODELS.fast
      : reasoningMode === 'deep'
      ? ASSISTANT_MODELS.deep
      : ASSISTANT_MODELS.general;

  const formatFirestoreSyncWarning = (err: any, action: string): string => {
    const code = String(err?.code || '');
    const msg = String(err?.message || '');
    if (code === 'permission-denied' || msg.toLowerCase().includes('missing or insufficient permissions')) {
      return `Could not ${action} to cloud history (Firestore permission denied). Chat still works in session memory until rules are deployed.`;
    }
    return `Cloud conversation history warning (${action}): ${msg || 'unavailable'}. Chat still works in session memory.`;
  };

  useEffect(() => {
    if (optedInAlert && !inputText.trim()) {
      setInputText(`Please explain the priority and recommended next steps for this ${optedInAlert.priority} alert from ${optedInAlert.sourceAppName}.`);
    }
  }, [optedInAlert]);

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, (u) => {
      setFirebaseUid(u ? u.uid : null);
      setAuthReady(true);
      if (!u) {
        setSyncWarning(null);
      }
    });
    return () => unsub();
  }, []);

  useEffect(() => {
    if (!authReady || !firebaseUid) {
      setThreads([]);
      return;
    }
    const unsub = subscribeChatThreads(
      firebaseUid,
      (list) => {
        setSyncWarning(null);
        setThreads(list);
        if (list.length > 0 && !activeThreadId) {
          const first = list[0];
          setActiveThreadId(first.id);
          setRolePreset(first.rolePreset);
          setSystemInstruction(first.systemInstruction);
          setReasoningMode(first.model === ASSISTANT_MODELS.fast ? 'fast' : 'standard');
        }
      },
      (err) => {
        setSyncWarning(formatFirestoreSyncWarning(err, 'load saved conversations'));
      }
    );
    return () => unsub();
  }, [authReady, firebaseUid]);

  useEffect(() => {
    if (!authReady || !firebaseUid || !activeThreadId) return;
    const unsub = subscribeChatMessages(
      firebaseUid,
      activeThreadId,
      (list) => {
        setMessages(
          list.map((m) => ({
            id: m.id,
            role: m.role,
            text: m.text,
            model: m.model,
            createdAt: m.createdAt ? m.createdAt.toISOString() : new Date().toISOString(),
          }))
        );
      },
      (err) => {
        setSyncWarning(formatFirestoreSyncWarning(err, 'load thread messages'));
      }
    );
    return () => unsub();
  }, [authReady, firebaseUid, activeThreadId]);

  useEffect(() => {
    threadEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, isSending]);

  const handleRoleChange = async (nextRole: ChatRolePreset) => {
    const preset = ROLE_PRESETS[nextRole];
    setRolePreset(nextRole);
    setSystemInstruction(preset.systemInstruction);
    setReasoningMode(preset.defaultMode);

    if (authReady && firebaseUid && activeThreadId) {
      try {
        await updateChatThreadInFirestore(firebaseUid, activeThreadId, {
          rolePreset: nextRole,
          systemInstruction: preset.systemInstruction,
          model: preset.defaultMode === 'fast' ? ASSISTANT_MODELS.fast : ASSISTANT_MODELS.general,
        });
      } catch (err: any) {
        setSyncWarning(formatFirestoreSyncWarning(err, 'save role change'));
      }
    }
  };

  const handleNewChat = async () => {
    setErrorMsg(null);
    setAvailableModelsHint(null);
    if (!authReady || !firebaseUid) {
      setActiveThreadId(null);
      setMessages([]);
      return;
    }

    try {
      const newId = await createChatThreadInFirestore(firebaseUid, {
        title: `${ROLE_PRESETS[rolePreset].label} Chat`,
        rolePreset,
        systemInstruction,
        model: activeModel,
      });
      setSyncWarning(null);
      setActiveThreadId(newId);
      setMessages([]);
    } catch (err: any) {
      // Non-blocking: still start a fresh local session chat even if Firestore fails
      setActiveThreadId(null);
      setMessages([]);
      setSyncWarning(formatFirestoreSyncWarning(err, 'create saved conversation'));
    }
  };

  const handleSelectThread = (thread: FirestoreChatThread) => {
    setErrorMsg(null);
    setAvailableModelsHint(null);
    setActiveThreadId(thread.id);
    setRolePreset(thread.rolePreset);
    setSystemInstruction(thread.systemInstruction);
    setReasoningMode(thread.model === ASSISTANT_MODELS.fast ? 'fast' : 'standard');
  };

  const handleDeleteThread = async (threadId: string, e: React.MouseEvent) => {
    e.stopPropagation();
    if (!authReady || !firebaseUid) return;
    try {
      await deleteChatThreadInFirestore(firebaseUid, threadId);
      if (activeThreadId === threadId) {
        setActiveThreadId(null);
        setMessages([]);
      }
    } catch (err: any) {
      setSyncWarning(formatFirestoreSyncWarning(err, 'delete conversation'));
    }
  };

  const handleSendMessage = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    const trimmed = inputText.trim();
    if (!trimmed || isSending) return;

    setErrorMsg(null);
    setAvailableModelsHint(null);
    setIsSending(true);
    setInputText('');

    const attachedAlert = optedInAlert;
    const optedInContextText = attachedAlert
      ? `[${attachedAlert.priority}] Source: ${attachedAlert.sourceAppName}\nTitle: ${attachedAlert.title}\nBody: ${attachedAlert.body}`.slice(
          0,
          2400
        )
      : undefined;

    // Clear the single-use opt-in alert once submitted so it isn't sent again unintentionally
    if (attachedAlert) {
      onClearOptedInAlert?.();
    }

    const historySnapshot = messages
      .filter((m) => !m.isOfflineFallback)
      .slice(-24)
      .map((m) => ({
        role: m.role,
        text: m.text,
      }));

    let threadIdToUse = activeThreadId;
    let persistedUserTurn = false;

    // 1. Non-blocking Firestore persistence: if saving fails, warn gently and STILL call /api/v1/assistant
    if (authReady && firebaseUid) {
      try {
        if (!threadIdToUse) {
          threadIdToUse = await createChatThreadInFirestore(firebaseUid, {
            title: trimmed.slice(0, 60),
            rolePreset,
            systemInstruction,
            model: activeModel,
          });
          setActiveThreadId(threadIdToUse);
        }

        if (threadIdToUse) {
          await addChatMessageInFirestore(firebaseUid, threadIdToUse, {
            role: 'user',
            text: trimmed,
            model: activeModel,
          });
          persistedUserTurn = true;
          setSyncWarning(null);
        }
      } catch (fsErr: any) {
        persistedUserTurn = false;
        setSyncWarning(formatFirestoreSyncWarning(fsErr, 'save your message'));
      }
    }

    if (!persistedUserTurn) {
      setMessages((prev) => [
        ...prev,
        {
          id: `usr_${Date.now()}`,
          role: 'user',
          text: trimmed,
          model: activeModel,
          createdAt: new Date().toISOString(),
        },
      ]);
    }

    // 2. Call server-side /api/v1/assistant (relative URL) — completely isolated from Firestore errors
    try {
      const authToken =
        typeof window !== 'undefined' ? window.localStorage.getItem('aegis_auth_token') : null;
      const customFocusText =
        systemInstruction !== ROLE_PRESETS[rolePreset].systemInstruction
          ? systemInstruction.slice(0, 400)
          : undefined;

      const res = await fetch('/api/v1/assistant', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(authToken ? { Authorization: `Bearer ${authToken}` } : {}),
        },
        body: JSON.stringify({
          message: trimmed,
          reasoningMode,
          rolePreset,
          ...(customFocusText ? { customFocus: customFocusText } : {}),
          ...(optedInContextText
            ? { explicitUserOptIn: true, optedInMessageContext: optedInContextText }
            : { explicitUserOptIn: false }),
          history: historySnapshot,
        }),
      });

      const data = await safeReadJson(res);

      if (!res.ok || !data?.success || !data?.reply) {
        const errCode = String(data?.errorCode || `HTTP_${res.status}`);
        let friendly = data?.message || data?.error || '';
        if (!friendly) {
          if (res.status === 401) {
            friendly = 'Your app session expired (HTTP 401). Please sign in again to use the AI Assistant.';
          } else if (res.status === 403) {
            friendly = 'Permission denied (HTTP 403). Check your GEMINI_API_KEY restrictions in Google Cloud.';
          } else if (res.status === 404) {
            friendly = 'Assistant model or route not found (HTTP 404). Check Settings & API → Test Assistant.';
          } else if (res.status === 429) {
            friendly = 'Rate limit or quota exceeded (HTTP 429). Please wait a moment and try again.';
          } else if (res.status === 503) {
            friendly = 'GEMINI_API_KEY is not configured in server secrets. Add it in Settings → Secrets.';
          } else {
            friendly = `Assistant request failed (HTTP ${res.status}). Run "Test Assistant" inside Settings & API.`;
          }
        }

        setErrorMsg(friendly);
        if (Array.isArray(data?.availableModels) && data.availableModels.length > 0) {
          setAvailableModelsHint(data.availableModels);
        }

        // Record ONLY safe error code (never prompt or message text)
        recordSafeDiagnostic({
          subsystem: 'ai_assistant',
          code: errCode,
          httpStatus: res.status,
          summary: friendly,
        });

        // Offline help fallback as a last resort so the user still gets actionable guidance
        const fallbackText =
          data?.offlineFallback ||
          'Offline AegisNotify Help: The live Gemini model is currently unavailable. Check Settings & API → Test Assistant to verify GEMINI_API_KEY and model access. Meanwhile, you can inspect alert priority scoring with the "Why?" button on any alert card.';

        setMessages((prev) => [
          ...prev,
          {
            id: `off_${Date.now()}`,
            role: 'model',
            text: fallbackText,
            model: 'offline-help',
            isOfflineFallback: true,
            createdAt: new Date().toISOString(),
          },
        ]);
        return;
      }

      const resolvedModel = (data.modelUsed || activeModel) as GeminiChatModel;
      setLastResolvedModel(resolvedModel);

      let persistedModelTurn = false;
      if (authReady && firebaseUid && threadIdToUse && persistedUserTurn) {
        try {
          await addChatMessageInFirestore(firebaseUid, threadIdToUse, {
            role: 'model',
            text: data.reply,
            model: resolvedModel,
          });
          await updateChatThreadInFirestore(firebaseUid, threadIdToUse, {
            ...(messages.length === 0 ? { title: trimmed.slice(0, 60) } : {}),
            messageCount: Math.min(500, historySnapshot.length + 2),
            model: resolvedModel,
          });
          persistedModelTurn = true;
        } catch (fsErr: any) {
          persistedModelTurn = false;
          setSyncWarning(formatFirestoreSyncWarning(fsErr, 'save assistant reply'));
        }
      }

      if (!persistedModelTurn) {
        setMessages((prev) => [
          ...prev,
          {
            id: `mdl_${Date.now()}`,
            role: 'model',
            text: data.reply,
            model: resolvedModel,
            createdAt: new Date().toISOString(),
          },
        ]);
      }
    } catch (err: any) {
      const msg =
        err?.name === 'TypeError'
          ? 'Network error: could not reach /api/v1/assistant. Confirm the AegisNotify server is running and try again.'
          : err?.message || 'Network error while contacting /api/v1/assistant.';
      setErrorMsg(msg);
      recordSafeDiagnostic({
        subsystem: 'ai_assistant',
        code: 'ASSISTANT_NETWORK_ERROR',
        summary: msg,
      });
      setMessages((prev) => [
        ...prev,
        {
          id: `off_${Date.now()}`,
          role: 'model',
          text: 'Offline AegisNotify Help: Could not reach the assistant endpoint. Check your connection or run "Test Assistant" inside Settings & API.',
          model: 'offline-help',
          isOfflineFallback: true,
          createdAt: new Date().toISOString(),
        },
      ]);
    } finally {
      setIsSending(false);
    }
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
      {/* Left Sidebar: Saved Threads & Role Configuration */}
      <div className="lg:col-span-4 space-y-4">
        <div className="glass-panel rounded-2xl border border-[#E5DDD0] p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center space-x-2.5">
              <div className="w-8 h-8 rounded-xl bg-[#FCECF4] border border-[#F2C4DC] text-[#B52A70] flex items-center justify-center">
                <Sparkles className="w-4 h-4" />
              </div>
              <div>
                <h3 className="text-sm font-semibold text-[#16161D]">Aegis AI Assistant</h3>
                <p className="text-[11px] text-[#6F6C7A]">
                  Server-only proxy · {firebaseUid ? 'Synced' : 'Session memory'}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={handleNewChat}
              className="px-3 py-1.5 rounded-xl bg-[#16161D] hover:bg-[#2A2935] text-[#FAF6F0] text-xs font-semibold flex items-center space-x-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5 text-[#F472B6]" />
              <span>New Chat</span>
            </button>
          </div>

          {/* Explicit Privacy Guarantee */}
          <div className="p-3 rounded-xl bg-emerald-50/80 border border-emerald-200 text-[11px] text-emerald-950 flex items-start gap-2">
            <ShieldCheck className="w-4 h-4 shrink-0 mt-0.5 text-emerald-700" />
            <span>
              <strong>Zero-auto-send privacy:</strong> Decrypted notifications are never sent automatically. Use <strong>Ask AI</strong> on a specific alert card if you want to share one explicitly. Never share passphrases, keys, or OTP codes.
            </span>
          </div>

          {/* Role Selector */}
          <div className="space-y-2">
            <label htmlFor="ai-role-preset" className="block text-xs font-semibold text-[#16161D]">
              Assistant Role
            </label>
            <select
              id="ai-role-preset"
              value={rolePreset}
              onChange={(e) => handleRoleChange(e.target.value as ChatRolePreset)}
              className="w-full bg-[#FAF6F0] border border-[#D8CEC0] rounded-xl px-3 py-2 text-xs text-[#16161D] focus:outline-none focus:ring-2 focus:ring-[#D9468F]/35 focus:border-[#D9468F]"
            >
              {Object.entries(ROLE_PRESETS).map(([key, val]) => (
                <option key={key} value={key}>
                  {val.label}
                </option>
              ))}
            </select>
            <p className="text-[11px] text-[#464451] leading-relaxed">
              {ROLE_PRESETS[rolePreset].description}
            </p>
          </div>

          {/* Reasoning Speed Selector */}
          <div className="space-y-2">
            <label className="block text-xs font-semibold text-[#16161D]">
              Model & Reasoning Mode
            </label>
            <div className="grid grid-cols-3 gap-1.5 p-1 bg-[#F2ECE2] border border-[#E5DDD0] rounded-xl text-[11px]">
              <button
                type="button"
                onClick={() => setReasoningMode('standard')}
                className={`py-2 px-2 rounded-lg flex items-center justify-center space-x-1 transition-all cursor-pointer ${
                  reasoningMode === 'standard'
                    ? 'bg-[#16161D] text-[#FAF6F0] font-semibold shadow-2xs'
                    : 'text-[#464451] hover:text-[#16161D]'
                }`}
              >
                <Bot className="w-3.5 h-3.5" />
                <span>General</span>
              </button>
              <button
                type="button"
                onClick={() => setReasoningMode('deep')}
                className={`py-2 px-2 rounded-lg flex items-center justify-center space-x-1 transition-all cursor-pointer ${
                  reasoningMode === 'deep'
                    ? 'bg-[#D9468F] text-[#FFFDF9] font-semibold shadow-2xs'
                    : 'text-[#464451] hover:text-[#16161D]'
                }`}
              >
                <Brain className="w-3.5 h-3.5" />
                <span>Deep</span>
              </button>
              <button
                type="button"
                onClick={() => setReasoningMode('fast')}
                className={`py-2 px-2 rounded-lg flex items-center justify-center space-x-1 transition-all cursor-pointer ${
                  reasoningMode === 'fast'
                    ? 'bg-[#FCECF4] text-[#B52A70] border border-[#F2C4DC] font-semibold shadow-2xs'
                    : 'text-[#464451] hover:text-[#16161D]'
                }`}
              >
                <Zap className="w-3.5 h-3.5" />
                <span>Fast</span>
              </button>
            </div>
            <div className="text-[11px] text-[#6F6C7A] font-mono">
              Target model:{' '}
              <span className="text-[#B52A70] font-medium">
                {activeModel}
                {reasoningMode === 'deep' ? ' (Thinking HIGH)' : ''}
              </span>
            </div>
          </div>

          <div className="space-y-2">
            <button
              type="button"
              onClick={() => setShowSystemEditor((v) => !v)}
              className="text-xs text-[#B52A70] hover:text-[#16161D] flex items-center space-x-1.5 font-medium transition-colors cursor-pointer"
            >
              <Sliders className="w-3.5 h-3.5" />
              <span>{showSystemEditor ? 'Hide Custom Focus' : 'Customize Focus'}</span>
            </button>
            {showSystemEditor && (
              <textarea
                rows={3}
                value={systemInstruction}
                onChange={(e) => {
                  setRolePreset('custom');
                  setSystemInstruction(e.target.value);
                }}
                className="w-full bg-[#FAF6F0] border border-[#D8CEC0] rounded-xl p-3 text-xs text-[#16161D] focus:outline-none focus:ring-2 focus:ring-[#D9468F]/35 focus:border-[#D9468F] resize-none"
                placeholder="Optional focus guidance (max 400 chars)..."
              />
            )}
          </div>
        </div>

        {/* Saved Firestore Conversation Threads */}
        {firebaseUid && (
          <div className="glass-panel rounded-2xl border border-[#E5DDD0] p-4 space-y-2.5">
            <div className="text-xs font-semibold text-[#16161D] flex items-center space-x-1.5">
              <MessageSquare className="w-3.5 h-3.5 text-[#D9468F]" />
              <span>Saved Conversations ({threads.length})</span>
            </div>
            {threads.length === 0 ? (
              <p className="text-xs text-[#6F6C7A] py-2">
                Send a message to start your first saved conversation.
              </p>
            ) : (
              <div className="space-y-1.5 max-h-60 overflow-y-auto pr-1">
                {threads.map((t) => (
                  <div
                    key={t.id}
                    onClick={() => handleSelectThread(t)}
                    className={`group flex items-center justify-between px-3 py-2 rounded-xl text-xs cursor-pointer transition-colors border ${
                      activeThreadId === t.id
                        ? 'bg-[#FCECF4] border-[#D9468F]/45 text-[#16161D]'
                        : 'bg-[#FAF6F0]/80 border-[#E5DDD0] text-[#464451] hover:bg-[#F2ECE2]'
                    }`}
                  >
                    <div className="truncate pr-2">
                      <div className="font-medium truncate">{t.title}</div>
                      <div className="text-[10px] text-[#6F6C7A] font-mono">
                        {t.model} · {t.messageCount} msgs
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={(e) => handleDeleteThread(t.id, e)}
                      className="opacity-60 hover:opacity-100 text-[#6F6C7A] hover:text-[#B52A70] p-1 cursor-pointer"
                      title="Delete conversation"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Right Pane: Scrollable Multi-Turn Conversation Thread */}
      <div className="lg:col-span-8 glass-panel rounded-2xl border border-[#E5DDD0] flex flex-col h-[640px] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#E5DDD0] bg-[#F2ECE2]/70 flex items-center justify-between gap-3">
          <div className="flex items-center space-x-2.5 min-w-0">
            <div className="w-8 h-8 rounded-xl bg-[#16161D] flex items-center justify-center text-[#FAF6F0] shrink-0">
              <Bot className="w-4 h-4 text-[#F472B6]" />
            </div>
            <div className="min-w-0">
              <div className="text-xs font-semibold text-[#16161D] truncate">
                {ROLE_PRESETS[rolePreset].label}
              </div>
              <div className="text-[11px] text-[#6F6C7A] truncate">
                Server-side /api/v1/assistant · {messages.length} message(s)
              </div>
            </div>
          </div>
          <span className="text-[11px] font-mono text-[#B52A70] font-medium whitespace-nowrap shrink-0">
            {lastResolvedModel && lastResolvedModel !== activeModel
              ? `${activeModel} → ${lastResolvedModel}`
              : activeModel}
          </span>
        </div>

        {/* Scrollable Message Thread */}
        <div className="flex-1 overflow-y-auto p-5 space-y-4 bg-[#FFFDF9]/70">
          {messages.length === 0 ? (
            <div className="h-full flex flex-col items-center justify-center text-center space-y-3 px-4">
              <div className="w-12 h-12 rounded-2xl bg-[#FCECF4] border border-[#F2C4DC] flex items-center justify-center text-[#B52A70]">
                <Sparkles className="w-6 h-6" />
              </div>
              <div className="space-y-1 max-w-md">
                <h4 className="font-display text-base font-semibold text-[#16161D]">
                  Ask AegisNotify Assistant
                </h4>
                <p className="text-xs text-[#464451] leading-relaxed">
                  Ask how notification priorities work, how to configure quiet hours, Gmail/WhatsApp sync, or your encryption vault. If Gemini is offline, built-in AegisNotify help still answers.
                </p>
              </div>
              <div className="flex flex-wrap items-center justify-center gap-2 pt-2">
                {[
                  'How does AegisNotify calculate notification priorities?',
                  'How do I connect Gmail read-only sync?',
                  'How does the encryption passphrase protect my keys?',
                ].map((prompt) => (
                  <button
                    key={prompt}
                    type="button"
                    onClick={() => setInputText(prompt)}
                    className="px-3 py-1.5 rounded-xl bg-[#FAF6F0] hover:bg-[#FCECF4] border border-[#E5DDD0] hover:border-[#D9468F]/40 text-[11px] text-[#16161D] transition-colors cursor-pointer"
                  >
                    {prompt}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            messages.map((msg) => (
              <div
                key={msg.id}
                className={`flex items-start gap-3 ${
                  msg.role === 'user' ? 'flex-row-reverse' : 'flex-row'
                }`}
              >
                <div
                  className={`w-7 h-7 rounded-xl flex items-center justify-center shrink-0 mt-0.5 ${
                    msg.role === 'user'
                      ? 'bg-[#16161D] text-[#FAF6F0]'
                      : msg.isOfflineFallback
                      ? 'bg-amber-100 border border-amber-300 text-amber-800'
                      : 'bg-[#FCECF4] border border-[#F2C4DC] text-[#B52A70]'
                  }`}
                >
                  {msg.role === 'user' ? (
                    <UserIcon className="w-3.5 h-3.5" />
                  ) : (
                    <Bot className="w-3.5 h-3.5" />
                  )}
                </div>

                <div
                  className={`max-w-[82%] rounded-2xl px-4 py-3 text-xs leading-relaxed whitespace-pre-wrap break-words ${
                    msg.role === 'user'
                      ? 'bg-[#16161D] text-[#FAF6F0] rounded-tr-sm shadow-xs'
                      : msg.isOfflineFallback
                      ? 'bg-amber-50 border border-amber-200 text-amber-950 rounded-tl-sm'
                      : 'bg-[#F2ECE2]/85 border border-[#E5DDD0] text-[#16161D] rounded-tl-sm'
                  }`}
                >
                  {msg.text}
                  <div
                    className={`mt-1.5 text-[10px] font-mono ${
                      msg.role === 'user' ? 'text-[#F5CBE0]' : 'text-[#6F6C7A]'
                    }`}
                  >
                    {msg.role === 'model' && msg.model ? `${msg.model} · ` : ''}
                    {new Date(msg.createdAt).toLocaleTimeString()}
                  </div>
                </div>
              </div>
            ))
          )}

          {isSending && (
            <div className="flex items-start gap-3">
              <div className="w-7 h-7 rounded-xl bg-[#FCECF4] border border-[#F2C4DC] text-[#B52A70] flex items-center justify-center shrink-0">
                <RefreshCw className="w-3.5 h-3.5 animate-spin" />
              </div>
              <div className="bg-[#F2ECE2]/85 border border-[#E5DDD0] rounded-2xl rounded-tl-sm px-4 py-3 text-xs text-[#464451]">
                Thinking on server ({activeModel})...
              </div>
            </div>
          )}

          <div ref={threadEndRef} />
        </div>

        {/* Explicitly Opted-In Single Alert Context Chip */}
        {optedInAlert && (
          <div className="mx-4 mb-2 p-2.5 rounded-xl bg-amber-50 border border-amber-300 text-xs text-amber-950 flex items-center justify-between gap-2">
            <div className="min-w-0 truncate">
              <strong>Opted-in Alert Attached:</strong> [{optedInAlert.priority}] {optedInAlert.title} ({optedInAlert.sourceAppName})
            </div>
            <button
              type="button"
              onClick={onClearOptedInAlert}
              aria-label="Remove attached alert"
              className="p-1 rounded-lg hover:bg-amber-100 text-amber-900 shrink-0 cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        )}

        {/* Non-blocking Cloud History Sync Warning */}
        {syncWarning && (
          <div className="mx-4 mb-2 p-2.5 rounded-xl bg-amber-50 border border-amber-200 text-amber-950 text-[11px] flex items-start justify-between gap-2">
            <div className="flex items-start gap-2 min-w-0">
              <AlertCircle className="w-3.5 h-3.5 text-amber-700 shrink-0 mt-0.5" />
              <span className="break-words">{syncWarning}</span>
            </div>
            <button
              type="button"
              onClick={() => setSyncWarning(null)}
              aria-label="Dismiss sync warning"
              className="p-0.5 rounded hover:bg-amber-100 text-amber-900 shrink-0 cursor-pointer"
            >
              <X className="w-3 h-3" />
            </button>
          </div>
        )}

        {/* Error Banner */}
        {errorMsg && (
          <div
            role="alert"
            className="mx-4 mb-2 p-3 rounded-xl bg-[#FDF2F6] border border-[#D9468F]/40 text-[#88134A] text-xs space-y-1"
          >
            <div className="flex items-start space-x-2">
              <AlertCircle className="w-4 h-4 text-[#D9468F] shrink-0 mt-0.5" />
              <span className="flex-1 break-words">{errorMsg}</span>
            </div>
            {availableModelsHint && availableModelsHint.length > 0 && (
              <div className="pl-6 font-mono text-[11px] text-[#6B123C]">
                Available models for your key: {availableModelsHint.join(', ')}
              </div>
            )}
          </div>
        )}

        {/* Composer */}
        <form
          onSubmit={handleSendMessage}
          className="p-4 border-t border-[#E5DDD0] bg-[#FAF6F0] flex items-end gap-2.5"
        >
          <textarea
            rows={2}
            value={inputText}
            onChange={(e) => setInputText(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault();
                void handleSendMessage();
              }
            }}
            placeholder="Ask AegisNotify Assistant... (Enter to send, Shift+Enter for new line)"
            className="flex-1 bg-[#FFFDF9] border border-[#D8CEC0] rounded-xl px-4 py-2.5 text-xs text-[#16161D] placeholder-[#8A8794] focus:outline-none focus:ring-2 focus:ring-[#D9468F]/35 focus:border-[#D9468F] resize-none"
          />
          <button
            type="submit"
            disabled={isSending || !inputText.trim()}
            className="px-4 py-3 rounded-xl bg-[#D9468F] hover:bg-[#B52A70] disabled:opacity-40 disabled:cursor-not-allowed text-[#FFFDF9] text-xs font-semibold flex items-center space-x-1.5 transition-all whitespace-nowrap shrink-0 shadow-xs cursor-pointer"
          >
            <Send className="w-3.5 h-3.5" />
            <span>Send</span>
          </button>
        </form>
      </div>
    </div>
  );
}
