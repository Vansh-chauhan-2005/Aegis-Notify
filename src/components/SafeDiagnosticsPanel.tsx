'use client';

import React, { useEffect, useState } from 'react';
import {
  Bug,
  ChevronDown,
  ChevronUp,
  Trash2,
  Sparkles,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
} from 'lucide-react';
import {
  clearSafeDiagnostics,
  getSafeDiagnostics,
  recordSafeDiagnostic,
  subscribeSafeDiagnostics,
  type SafeDiagnosticEntry,
} from '../lib/diagnostics/safeDebugStore.js';
import { FIREBASE_CONFIG_DIAGNOSTIC } from '../lib/firebase/client.js';
import { safeReadJson } from '../lib/http/safeJson.js';

interface SafeDiagnosticsPanelProps {
  showAssistantHealthCheck?: boolean;
  defaultOpen?: boolean;
}

export default function SafeDiagnosticsPanel({
  showAssistantHealthCheck = false,
  defaultOpen = false,
}: SafeDiagnosticsPanelProps) {
  const [open, setOpen] = useState(defaultOpen);
  const [entries, setEntries] = useState<SafeDiagnosticEntry[]>(() => getSafeDiagnostics());
  const [testingAi, setTestingAi] = useState(false);
  const [aiResult, setAiResult] = useState<{
    ok: boolean;
    model?: string;
    errorCode?: string;
    message: string;
    availableModels?: string[];
  } | null>(null);

  useEffect(() => {
    return subscribeSafeDiagnostics(() => {
      setEntries(getSafeDiagnostics());
    });
  }, []);

  const handleTestAssistant = async () => {
    setTestingAi(true);
    setAiResult(null);
    try {
      const token =
        typeof window !== 'undefined' ? window.localStorage.getItem('aegis_auth_token') || '' : '';
      const res = await fetch('/api/v1/assistant', {
        headers: { Authorization: `Bearer ${token}` },
      });
      const json = await safeReadJson(res);
      const ok = Boolean(json?.ok || json?.success);
      const result = {
        ok,
        model: json?.model,
        errorCode: json?.errorCode,
        message: json?.message || (ok ? 'OK' : `HTTP ${res.status}`),
        availableModels: Array.isArray(json?.availableModels) ? json.availableModels : undefined,
      };
      setAiResult(result);
      recordSafeDiagnostic({
        subsystem: 'ai_assistant',
        code: ok ? 'HEALTH_OK' : String(result.errorCode || `HTTP_${res.status}`),
        httpStatus: res.status,
        summary: result.message,
      });
    } catch (err: any) {
      const msg = err?.message || 'Unable to reach /api/v1/assistant.';
      setAiResult({ ok: false, errorCode: 'NETWORK_ERROR', message: msg });
      recordSafeDiagnostic({
        subsystem: 'ai_assistant',
        code: 'NETWORK_ERROR',
        summary: msg,
      });
    } finally {
      setTestingAi(false);
    }
  };

  const subsystemBadge = (sub: SafeDiagnosticEntry['subsystem']) => {
    switch (sub) {
      case 'firebase':
        return 'bg-amber-100 text-amber-900';
      case 'google_oauth':
        return 'bg-blue-100 text-blue-900';
      case 'gmail_api':
        return 'bg-rose-100 text-rose-900';
      case 'ai_assistant':
        return 'bg-purple-100 text-purple-900';
    }
  };

  return (
    <div className="rounded-2xl bg-[#FFFDF9] border border-[#E5DDD0] overflow-hidden">
      <div className="px-4 py-3 flex items-center justify-between gap-3 bg-[#FAF6F0]">
        <button
          type="button"
          onClick={() => setOpen((v) => !v)}
          className="flex items-center gap-2 text-xs font-semibold text-[#16161D] cursor-pointer"
        >
          <Bug className="w-4 h-4 text-[#B52A70]" />
          <span>Safe Integration Diagnostics</span>
          <span className="px-2 py-0.5 rounded-md text-[10px] font-mono bg-[#F2ECE2] text-[#464451]">
            {entries.length} event{entries.length === 1 ? '' : 's'}
          </span>
          {open ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
        </button>

        {showAssistantHealthCheck && (
          <button
            type="button"
            onClick={handleTestAssistant}
            disabled={testingAi}
            className="px-3 py-1.5 rounded-xl bg-[#16161D] hover:bg-[#2A2A35] text-[#FAF6F0] text-xs font-semibold flex items-center gap-1.5 disabled:opacity-60 cursor-pointer"
          >
            {testingAi ? (
              <RefreshCw className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Sparkles className="w-3.5 h-3.5 text-[#F472B6]" />
            )}
            <span>{testingAi ? 'Testing...' : 'Test Assistant'}</span>
          </button>
        )}
      </div>

      {aiResult && (
        <div
          className={`mx-4 mt-3 p-3 rounded-xl border text-xs flex items-start gap-2 ${
            aiResult.ok
              ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
              : 'bg-rose-50 border-rose-200 text-rose-900'
          }`}
        >
          {aiResult.ok ? (
            <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-600" />
          ) : (
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-rose-600" />
          )}
          <div className="space-y-1">
            <div className="font-semibold">
              Assistant Health Check: {aiResult.ok ? 'OK' : aiResult.errorCode || 'FAILED'}
              {aiResult.model ? ` (${aiResult.model})` : ''}
            </div>
            <div>{aiResult.message}</div>
            {aiResult.availableModels && aiResult.availableModels.length > 0 && (
              <div className="font-mono text-[11px]">
                Available models for your key: {aiResult.availableModels.join(', ')}
              </div>
            )}
          </div>
        </div>
      )}

      {open && (
        <div className="p-4 space-y-3 border-t border-[#EFE8DC]">
          <div className="text-[11px] text-[#6F6C7A] bg-[#FAF6F0] p-2.5 rounded-xl border border-[#EFE8DC] flex flex-wrap items-center justify-between gap-2">
            <div>
              <strong className="text-[#16161D]">Firebase Web Config:</strong>{' '}
              <span className="font-mono">
                projectId={FIREBASE_CONFIG_DIAGNOSTIC.projectId} · authDomain=
                {FIREBASE_CONFIG_DIAGNOSTIC.authDomain} · apiKey=
                {FIREBASE_CONFIG_DIAGNOSTIC.apiKeyPresent ? 'configured' : 'MISSING'}
              </span>
            </div>
            {entries.length > 0 && (
              <button
                type="button"
                onClick={clearSafeDiagnostics}
                className="text-[11px] font-semibold text-[#B52A70] hover:underline flex items-center gap-1 cursor-pointer"
              >
                <Trash2 className="w-3 h-3" />
                Clear Log
              </button>
            )}
          </div>

          <p className="text-[11px] text-[#6F6C7A]">
            Logs only error codes and safe diagnostic hints from Firebase, Google OAuth, Gmail API, and the AI Assistant. Never logs tokens, secrets, passphrases, or message content.
          </p>

          {entries.length === 0 ? (
            <div className="text-xs text-[#6F6C7A] py-3 text-center">
              No integration errors recorded in this session.
            </div>
          ) : (
            <div className="space-y-2 max-h-60 overflow-y-auto pr-1">
              {entries.map((item) => (
                <div
                  key={item.id}
                  className="p-2.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-xs space-y-1"
                >
                  <div className="flex items-center justify-between gap-2 flex-wrap">
                    <div className="flex items-center gap-1.5">
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-bold uppercase ${subsystemBadge(
                          item.subsystem
                        )}`}
                      >
                        {item.subsystem}
                      </span>
                      <code className="font-mono font-bold text-[#16161D]">{item.code}</code>
                      {item.httpStatus ? (
                        <span className="font-mono text-[10px] text-[#6F6C7A]">
                          HTTP {item.httpStatus}
                        </span>
                      ) : null}
                    </div>
                    <span className="text-[10px] font-mono text-[#6F6C7A]">
                      {new Date(item.timestamp).toLocaleTimeString()}
                    </span>
                  </div>
                  <div className="text-[#464451]">{item.summary}</div>
                  {item.hint && <div className="text-[11px] text-[#6F6C7A]">Fix: {item.hint}</div>}
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
