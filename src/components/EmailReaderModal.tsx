'use client';

import React, { useEffect, useState, useMemo } from 'react';
import DOMPurify from 'dompurify';
import {
  ArrowLeft,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Info,
  ChevronDown,
  ChevronUp,
  ExternalLink,
  Paperclip,
  Image as ImageIcon,
  FileText,
  Code2,
  Bot,
  Lock,
  X,
  RefreshCw,
} from 'lucide-react';
import { gmailStore } from '../lib/integrations/gmailStore.js';
import { safeReadJson } from '../lib/http/safeJson.js';
import { fetchFullGmailMessageDirectlyInBrowser } from '../lib/integrations/browserGmailClient.js';
import {
  redactEmailForAiAnalysis,
  type EmailRiskReport,
  type ExtractedEmailLink,
} from '../lib/integrations/emailThreatAnalyzer.js';

interface ReaderMessagePayload {
  id: string;
  threadId: string;
  from: string;
  replyTo: string;
  to: string;
  date: string;
  subject: string;
  snippet: string;
  internalDateMs: number;
  labelIds: string[];
  textBody: string;
  htmlBody: string;
  attachments: Array<{
    filename: string;
    mimeType: string;
    size: number;
    sha256?: string;
  }>;
}

interface ReaderApiResponse {
  message: ReaderMessagePayload;
  risk: EmailRiskReport;
  threatIntel: {
    safeBrowsingEnabled: boolean;
    safeBrowsingChecked: boolean;
    virusTotalEnabled: boolean;
    virusTotalChecked: boolean;
  };
}

export interface EmailReaderModalProps {
  messageId: string;
  fallbackSubject?: string;
  fallbackFrom?: string;
  onClose: () => void;
  onAskAiAboutEmail?: (payload: {
    id: string;
    title: string;
    body: string;
    sourceAppName: string;
    priority: string;
  }) => void;
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function buildSanitizedEmailSrcDoc(rawHtml: string, allowRemoteImages: boolean): string {
  const cleanHtml = DOMPurify.sanitize(rawHtml, {
    USE_PROFILES: { html: true },
    FORBID_TAGS: [
      'script',
      'iframe',
      'object',
      'embed',
      'form',
      'input',
      'button',
      'textarea',
      'select',
      'meta',
      'base',
      'link',
      'audio',
      'video',
      'source',
    ],
    FORBID_ATTR: [
      'onerror',
      'onload',
      'onclick',
      'onmouseover',
      'onfocus',
      'onblur',
      'formaction',
      'xlink:href',
    ],
    ALLOW_DATA_ATTR: false,
  });

  // Strip remote image loading & CSS background URLs by default to block tracking pixels
  let processedHtml = cleanHtml;
  if (!allowRemoteImages) {
    processedHtml = processedHtml
      .replace(/\s(src|srcset)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, ' data-blocked-$1=""')
      .replace(/url\(\s*(['"]?)(https?:|\/\/)[^)]+\)/gi, 'none');
  }

  // Neutralize anchor clicks inside the sandboxed iframe so links can ONLY be opened via our confirmed Links Found list
  processedHtml = processedHtml.replace(
    /<a\b([^>]*?)href\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi,
    '<a$1data-href=$2 title="Use the Links Found section below to inspect and confirm before opening"'
  );

  const imgSrcDirective = allowRemoteImages ? 'https: data:' : "'none'";

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src ${imgSrcDirective}; style-src 'unsafe-inline'; font-src 'none'; script-src 'none'; connect-src 'none'; form-action 'none';" />
<style>
  body {
    margin: 0;
    padding: 16px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    font-size: 13px;
    line-height: 1.6;
    color: #16161D;
    background: #FFFDF9;
    word-break: break-word;
  }
  img { max-width: 100%; height: auto; }
  a { color: #B52A70; text-decoration: underline; cursor: not-allowed; }
  pre, code { white-space: pre-wrap; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
  blockquote { border-left: 3px solid #E5DDD0; margin: 8px 0; padding-left: 12px; color: #464451; }
</style>
</head>
<body>${processedHtml}</body>
</html>`;
}

export function getRiskBadgeStyle(level: EmailRiskReport['riskLevel']): {
  bg: string;
  text: string;
  border: string;
} {
  switch (level) {
    case 'HIGH':
      return { bg: 'bg-rose-100', text: 'text-rose-900', border: 'border-rose-300' };
    case 'MEDIUM':
      return { bg: 'bg-amber-100', text: 'text-amber-900', border: 'border-amber-300' };
    case 'LOW':
      return { bg: 'bg-yellow-50', text: 'text-yellow-900', border: 'border-yellow-200' };
    case 'NO_WARNING_SIGNS':
    default:
      return { bg: 'bg-emerald-50', text: 'text-emerald-800', border: 'border-emerald-200' };
  }
}

export default function EmailReaderModal({
  messageId,
  fallbackSubject,
  fallbackFrom,
  onClose,
  onAskAiAboutEmail,
}: EmailReaderModalProps) {
  // Email body lives strictly in this component's memory and is cleared on unmount/close
  const [data, setData] = useState<ReaderApiResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ message: string; isAuthError?: boolean } | null>(null);
  const [viewMode, setViewMode] = useState<'text' | 'html'>('text');
  const [allowRemoteImages, setAllowRemoteImages] = useState(false);
  const [showWhyFlagged, setShowWhyFlagged] = useState(false);
  const [confirmLink, setConfirmLink] = useState<ExtractedEmailLink | null>(null);
  const [showAiConfirm, setShowAiConfirm] = useState(false);

  const tryBrowserDirectRead = async (): Promise<boolean> => {
    const browserToken = gmailStore.getState().accessToken;
    if (!browserToken) return false;
    const direct = await fetchFullGmailMessageDirectlyInBrowser(browserToken, messageId);
    if (direct.ok) {
      const payload: ReaderApiResponse = {
        message: {
          id: direct.message.id,
          threadId: direct.message.threadId,
          from: direct.message.from,
          replyTo: direct.message.replyTo,
          to: direct.message.to,
          date: direct.message.date,
          subject: direct.message.subject,
          snippet: direct.message.snippet,
          internalDateMs: direct.message.internalDateMs,
          labelIds: direct.message.labelIds,
          textBody: direct.message.textBody,
          htmlBody: direct.message.htmlBody,
          attachments: direct.message.attachments.map((a) => ({
            filename: a.filename,
            mimeType: a.mimeType,
            size: a.size,
            sha256: a.sha256,
          })),
        },
        risk: direct.risk,
        threatIntel: {
          safeBrowsingEnabled: false,
          safeBrowsingChecked: false,
          virusTotalEnabled: false,
          virusTotalChecked: false,
        },
      };
      setData(payload);
      setViewMode(payload.message.textBody ? 'text' : payload.message.htmlBody ? 'html' : 'text');
      setShowWhyFlagged(payload.risk.riskLevel === 'HIGH' || payload.risk.riskLevel === 'MEDIUM');
      return true;
    }
    setError({
      message: direct.error.userMessage,
      isAuthError: direct.error.httpStatus === 401,
    });
    return true;
  };

  const loadFullMessage = async () => {
    setLoading(true);
    setError(null);
    setAllowRemoteImages(false);
    try {
      const res = await fetch(`/api/v1/gmail/message/${encodeURIComponent(messageId)}`, {
        headers: gmailStore.buildHeaders(),
      });
      const json = await safeReadJson(res);

      // If server did not receive the browser header (diagnosis === 'disconnected') or had a 5xx hiccup,
      // seamlessly read directly from Gmail API in browser with Authorization: Bearer <token>.
      if (
        ((res.status === 401 && json?.diagnosis === 'disconnected') || res.status >= 500) &&
        gmailStore.getState().accessToken
      ) {
        const handled = await tryBrowserDirectRead();
        if (handled) return;
      }

      if (res.status === 401 || json?.needsGmailAuth) {
        setError({
          message:
            json?.message && !/^please connect gmail/i.test(String(json.message))
              ? json.message
              : 'Session expired — click Reconnect Gmail to continue.',
          isAuthError: true,
        });
        return;
      }
      if (res.status === 429) {
        setError({
          message:
            json?.message || 'Gmail rate limit reached. Please wait a few seconds and retry.',
        });
        return;
      }
      if (!res.ok || !json?.success || !json?.data) {
        setError({
          message: json?.message || `Unable to open this email (HTTP ${res.status}).`,
        });
        return;
      }

      const payload = json.data as ReaderApiResponse;
      setData(payload);
      // Prefer plain text by default; fall back to sanitized HTML only if plain text is absent
      setViewMode(payload.message.textBody ? 'text' : payload.message.htmlBody ? 'html' : 'text');
      setShowWhyFlagged(payload.risk.riskLevel === 'HIGH' || payload.risk.riskLevel === 'MEDIUM');
    } catch (err: any) {
      if (gmailStore.getState().accessToken) {
        const handled = await tryBrowserDirectRead();
        if (handled) return;
      }
      setError({
        message: err?.message || 'Could not reach the Gmail reader endpoint.',
      });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadFullMessage();
    return () => {
      // Explicitly drop full email body from component memory on close/unmount
      setData(null);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [messageId]);

  const sanitizedHtmlDoc = useMemo(() => {
    if (!data?.message.htmlBody) return '';
    return buildSanitizedEmailSrcDoc(data.message.htmlBody, allowRemoteImages);
  }, [data?.message.htmlBody, allowRemoteImages]);

  const aiRedactedPreview = useMemo(() => {
    if (!data) return null;
    const rawBody = (data.message.textBody || data.message.snippet || '').slice(0, 3000);
    const combined = [
      `From: ${data.message.from}`,
      data.message.replyTo ? `Reply-To: ${data.message.replyTo}` : '',
      `Subject: ${data.message.subject}`,
      `Heuristic Risk: ${data.risk.riskLabel} (Score ${data.risk.score}/100)`,
      data.risk.reasons.length > 0
        ? `Flagged Signals: ${data.risk.reasons.map((r) => r.title).join('; ')}`
        : '',
      '',
      rawBody,
    ]
      .filter(Boolean)
      .join('\n');
    return redactEmailForAiAnalysis(combined);
  }, [data]);

  const replyToDiffers = Boolean(
    data?.message.replyTo &&
      data.message.replyTo.toLowerCase().trim() !== data.message.from.toLowerCase().trim()
  );

  const badgeTone = data ? getRiskBadgeStyle(data.risk.riskLevel) : null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#16161D]/60 backdrop-blur-xs p-3 sm:p-5"
      role="dialog"
      aria-modal="true"
      aria-label="In-App Read-Only Email Reader"
    >
      <div className="w-full max-w-4xl max-h-[92vh] rounded-3xl bg-[#FFFDF9] border border-[#E5DDD0] shadow-2xl flex flex-col overflow-hidden">
        {/* Top Bar */}
        <div className="px-5 py-3.5 border-b border-[#EFE8DC] bg-[#FAF6F0] flex items-center justify-between gap-3 flex-wrap">
          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={() => {
                setData(null);
                onClose();
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] hover:border-[#D9468F] text-xs font-semibold text-[#16161D] cursor-pointer"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              Back to inbox
            </button>
            <span className="text-[11px] font-mono text-[#6F6C7A] hidden sm:inline">
              Read-Only · Memory Only (Never Stored)
            </span>
          </div>

          <div className="flex items-center gap-2">
            {data && onAskAiAboutEmail && (
              <button
                type="button"
                onClick={() => setShowAiConfirm(true)}
                className="px-3 py-1.5 rounded-xl bg-[#FCECF4] border border-[#F2C4DC] hover:border-[#D9468F] text-[#9A1E5B] text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
              >
                <Bot className="w-3.5 h-3.5" />
                Ask AI to analyze this email
              </button>
            )}
            <button
              type="button"
              aria-label="Close email reader"
              onClick={() => {
                setData(null);
                onClose();
              }}
              className="p-1.5 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] text-[#6F6C7A] hover:text-[#16161D] cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Scrollable Content */}
        <div className="flex-1 overflow-y-auto p-5 sm:p-6 space-y-5">
          {loading ? (
            <div className="space-y-4 animate-pulse" aria-busy="true">
              <div className="h-6 bg-[#EFE8DC] rounded-lg w-2/3" />
              <div className="h-4 bg-[#EFE8DC] rounded-lg w-1/2" />
              <div className="h-16 bg-[#FAF6F0] border border-[#E5DDD0] rounded-2xl" />
              <div className="h-48 bg-[#FAF6F0] border border-[#E5DDD0] rounded-2xl" />
              <div className="text-xs text-[#6F6C7A] text-center">
                Fetching email on demand{fallbackSubject ? ` (“${fallbackSubject}”)` : ''} and running local risk checks...
              </div>
            </div>
          ) : error ? (
            <div className="rounded-2xl bg-rose-50 border border-rose-200 p-5 space-y-3 text-xs text-rose-900">
              <div className="flex items-start gap-2.5 font-semibold">
                <ShieldAlert className="w-5 h-5 text-rose-700 shrink-0 mt-0.5" />
                <div>
                  <div className="text-sm font-bold">Could not load this email</div>
                  <p className="mt-1 font-normal">{error.message}</p>
                  {fallbackFrom && (
                    <p className="mt-1 text-[11px] text-rose-700">From: {fallbackFrom}</p>
                  )}
                </div>
              </div>
              <div className="flex items-center gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => void loadFullMessage()}
                  className="px-3.5 py-2 rounded-xl bg-[#16161D] text-[#FAF6F0] font-semibold inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  Retry
                </button>
                <button
                  type="button"
                  onClick={onClose}
                  className="px-3.5 py-2 rounded-xl bg-white border border-rose-200 text-rose-900 font-semibold cursor-pointer"
                >
                  Back to inbox
                </button>
              </div>
            </div>
          ) : data ? (
            <>
              {/* Email Headers */}
              <div className="space-y-2 border-b border-[#EFE8DC] pb-4">
                <h2 className="text-lg sm:text-xl font-display font-bold text-[#16161D] break-words">
                  {data.message.subject}
                </h2>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-xs text-[#464451]">
                  <div className="break-words">
                    <strong className="text-[#16161D]">From:</strong> {data.message.from}
                  </div>
                  <div className="sm:text-right font-mono text-[11px] text-[#6F6C7A]">
                    {data.message.date || new Date(data.message.internalDateMs).toLocaleString()}
                  </div>
                  {replyToDiffers && (
                    <div className="sm:col-span-2 px-2.5 py-1.5 rounded-lg bg-amber-50 border border-amber-200 text-amber-900 text-xs">
                      <strong>Reply-To (differs from From):</strong> {data.message.replyTo}
                    </div>
                  )}
                  {data.message.to && (
                    <div className="sm:col-span-2 break-words text-[11px] text-[#6F6C7A]">
                      <strong className="text-[#464451]">To:</strong> {data.message.to}
                    </div>
                  )}
                </div>
              </div>

              {/* Suspicious / Malware Heuristic Risk Banner */}
              <div
                className={`rounded-2xl border p-4 space-y-3 ${
                  data.risk.riskLevel === 'HIGH'
                    ? 'bg-rose-50 border-rose-300'
                    : data.risk.riskLevel === 'MEDIUM'
                    ? 'bg-amber-50 border-amber-200'
                    : data.risk.riskLevel === 'LOW'
                    ? 'bg-yellow-50/70 border-yellow-200'
                    : 'bg-emerald-50/60 border-emerald-200'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-2.5 flex-wrap">
                    {data.risk.riskLevel === 'HIGH' ? (
                      <ShieldAlert className="w-5 h-5 text-rose-700 shrink-0" />
                    ) : data.risk.riskLevel === 'MEDIUM' ? (
                      <AlertTriangle className="w-5 h-5 text-amber-700 shrink-0" />
                    ) : data.risk.riskLevel === 'LOW' ? (
                      <Info className="w-5 h-5 text-yellow-800 shrink-0" />
                    ) : (
                      <ShieldCheck className="w-5 h-5 text-emerald-700 shrink-0" />
                    )}

                    <span
                      className={`px-2.5 py-0.5 rounded-full text-xs font-bold border ${badgeTone?.bg} ${badgeTone?.text} ${badgeTone?.border}`}
                    >
                      {data.risk.riskLabel}
                    </span>

                    <span className="text-[11px] font-mono text-[#464451]">
                      Risk score {data.risk.score}/100
                    </span>
                    <span className="text-[11px] text-[#6F6C7A]">
                      · {data.risk.disclaimer}
                    </span>
                  </div>

                  <button
                    type="button"
                    onClick={() => setShowWhyFlagged((v) => !v)}
                    className="px-3 py-1 rounded-xl bg-white/90 border border-[#E5DDD0] text-xs font-semibold text-[#16161D] inline-flex items-center gap-1 cursor-pointer"
                  >
                    <span>
                      {data.risk.reasons.length > 0
                        ? `Why was this flagged? (${data.risk.reasons.length})`
                        : 'View check details'}
                    </span>
                    {showWhyFlagged ? (
                      <ChevronUp className="w-3.5 h-3.5" />
                    ) : (
                      <ChevronDown className="w-3.5 h-3.5" />
                    )}
                  </button>
                </div>

                {showWhyFlagged && (
                  <div className="pt-2 border-t border-black/10 space-y-3 text-xs">
                    {/* Auth Summary Pills */}
                    <div className="flex flex-wrap items-center gap-2">
                      {(['spf', 'dkim', 'dmarc'] as const).map((k) => {
                        const val = data.risk.authSummary[k];
                        const tone =
                          val === 'pass'
                            ? 'bg-emerald-100 text-emerald-900 border-emerald-200'
                            : val === 'fail'
                            ? 'bg-rose-100 text-rose-900 border-rose-300'
                            : 'bg-white text-[#6F6C7A] border-[#E5DDD0]';
                        return (
                          <span
                            key={k}
                            className={`px-2 py-0.5 rounded-md font-mono text-[10px] font-bold uppercase border ${tone}`}
                          >
                            {k}: {val}
                          </span>
                        );
                      })}
                      <span className="text-[11px] text-[#6F6C7A]">
                        Safe Browsing:{' '}
                        {data.threatIntel.safeBrowsingChecked
                          ? 'Checked'
                          : data.threatIntel.safeBrowsingEnabled
                          ? 'No URLs to check'
                          : 'Optional key not set'}
                        {' · '}VirusTotal Hash:{' '}
                        {data.threatIntel.virusTotalChecked
                          ? 'Checked (SHA-256 only)'
                          : data.threatIntel.virusTotalEnabled
                          ? 'No attachments checked'
                          : 'Optional key not set'}
                      </span>
                    </div>

                    {data.risk.reasons.length === 0 ? (
                      <p className="text-emerald-900">
                        No suspicious patterns were detected in headers, links, attachments, or wording. Always double-check unexpected requests — heuristic check, not an antivirus.
                      </p>
                    ) : (
                      <ul className="space-y-2">
                        {data.risk.reasons.map((r, idx) => (
                          <li
                            key={`${r.category}_${idx}`}
                            className="p-2.5 rounded-xl bg-white/90 border border-[#E5DDD0] space-y-0.5"
                          >
                            <div className="flex items-center gap-2">
                              <span
                                className={`px-1.5 py-0.5 rounded text-[10px] font-bold uppercase ${
                                  r.severity === 'high'
                                    ? 'bg-rose-100 text-rose-900'
                                    : r.severity === 'medium'
                                    ? 'bg-amber-100 text-amber-900'
                                    : 'bg-slate-100 text-slate-700'
                                }`}
                              >
                                {r.severity}
                              </span>
                              <span className="font-bold text-[#16161D]">{r.title}</span>
                            </div>
                            <p className="text-[#464451] text-[11px] leading-relaxed">{r.detail}</p>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}
              </div>

              {/* Body Mode Controls */}
              <div className="space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => setViewMode('text')}
                      className={`px-3 py-1.5 rounded-xl text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer ${
                        viewMode === 'text'
                          ? 'bg-[#16161D] text-[#FAF6F0]'
                          : 'bg-[#FAF6F0] border border-[#E5DDD0] text-[#464451]'
                      }`}
                    >
                      <FileText className="w-3.5 h-3.5" />
                      Plain Text
                    </button>
                    {data.message.htmlBody && (
                      <button
                        type="button"
                        onClick={() => setViewMode('html')}
                        className={`px-3 py-1.5 rounded-xl text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer ${
                          viewMode === 'html'
                            ? 'bg-[#16161D] text-[#FAF6F0]'
                            : 'bg-[#FAF6F0] border border-[#E5DDD0] text-[#464451]'
                        }`}
                      >
                        <Code2 className="w-3.5 h-3.5" />
                        Sanitized HTML (Sandboxed)
                      </button>
                    )}
                  </div>

                  {viewMode === 'html' && data.message.htmlBody && (
                    <button
                      type="button"
                      onClick={() => setAllowRemoteImages((v) => !v)}
                      className={`px-3 py-1.5 rounded-xl text-xs font-semibold inline-flex items-center gap-1.5 border cursor-pointer ${
                        allowRemoteImages
                          ? 'bg-amber-50 border-amber-300 text-amber-900'
                          : 'bg-[#FAF6F0] border-[#E5DDD0] text-[#464451] hover:border-[#D9468F]'
                      }`}
                    >
                      <ImageIcon className="w-3.5 h-3.5" />
                      {allowRemoteImages
                        ? 'Remote images enabled (click to block)'
                        : 'Load images for this email'}
                    </button>
                  )}
                </div>

                {viewMode === 'html' && data.message.htmlBody ? (
                  <div className="rounded-2xl border border-[#E5DDD0] overflow-hidden bg-[#FFFDF9]">
                    <div className="px-3.5 py-2 bg-[#FAF6F0] border-b border-[#EFE8DC] text-[11px] text-[#6F6C7A] flex items-center justify-between gap-2 flex-wrap">
                      <span>
                        Rendered in strict sandboxed iframe (scripts disabled,{' '}
                        {allowRemoteImages
                          ? 'remote images loaded for this email only'
                          : 'remote images & tracking pixels blocked'}
                        ).
                      </span>
                    </div>
                    <iframe
                      title="Sanitized email content"
                      sandbox=""
                      srcDoc={sanitizedHtmlDoc}
                      className="w-full min-h-[320px] max-h-[520px] bg-[#FFFDF9] border-0"
                    />
                  </div>
                ) : (
                  <div className="rounded-2xl bg-[#FAF6F0] border border-[#E5DDD0] p-4 sm:p-5 text-xs sm:text-sm text-[#16161D] leading-relaxed whitespace-pre-wrap break-words font-sans max-h-[460px] overflow-y-auto">
                    {data.message.textBody ||
                      data.message.snippet ||
                      '(This email has no plain-text body. Switch to Sanitized HTML above to view it safely.)'}
                  </div>
                )}
              </div>

              {/* Links Found (Inspect & Confirm Before Opening) */}
              <div className="rounded-2xl bg-[#FAF6F0] border border-[#E5DDD0] p-4 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-xs font-bold uppercase tracking-wider text-[#16161D] flex items-center gap-1.5">
                    <ExternalLink className="w-3.5 h-3.5 text-[#D9468F]" />
                    Links Found ({data.risk.extractedLinks.length})
                  </h3>
                  <span className="text-[11px] text-[#6F6C7A]">
                    Always shows real destination · Confirmation required before opening
                  </span>
                </div>

                {data.risk.extractedLinks.length === 0 ? (
                  <p className="text-xs text-[#6F6C7A]">No external links found in this email.</p>
                ) : (
                  <div className="space-y-2 max-h-56 overflow-y-auto">
                    {data.risk.extractedLinks.map((link, idx) => {
                      const isSuspicious = link.flags.length > 0;
                      return (
                        <div
                          key={`${link.href}_${idx}`}
                          className={`p-3 rounded-xl border flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 text-xs ${
                            isSuspicious
                              ? 'bg-rose-50/70 border-rose-200'
                              : 'bg-[#FFFDF9] border-[#E5DDD0]'
                          }`}
                        >
                          <div className="min-w-0 space-y-1">
                            {link.displayText && link.displayText !== link.href && (
                              <div className="text-[#464451] truncate">
                                <span className="font-semibold">Text:</span> {link.displayText}
                              </div>
                            )}
                            <div className="font-mono text-[11px] text-[#16161D] break-all">
                              <span className="font-sans font-semibold text-[#6F6C7A]">
                                Destination:{' '}
                              </span>
                              {link.href}
                            </div>
                            {link.flags.length > 0 && (
                              <div className="flex flex-wrap gap-1 pt-0.5">
                                {link.flags.map((flag) => (
                                  <span
                                    key={flag}
                                    className="px-2 py-0.5 rounded bg-rose-100 text-rose-900 text-[10px] font-bold"
                                  >
                                    {flag}
                                  </span>
                                ))}
                              </div>
                            )}
                          </div>
                          <button
                            type="button"
                            onClick={() => setConfirmLink(link)}
                            className="px-3 py-1.5 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] hover:border-[#D9468F] text-xs font-semibold text-[#16161D] shrink-0 inline-flex items-center gap-1 cursor-pointer"
                          >
                            <ExternalLink className="w-3 h-3" />
                            Inspect / Open
                          </button>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Attachments (List-Only — NEVER download/open/execute) */}
              {data.message.attachments.length > 0 && (
                <div className="rounded-2xl bg-[#FAF6F0] border border-[#E5DDD0] p-4 space-y-3">
                  <div className="flex items-center justify-between gap-2 flex-wrap">
                    <h3 className="text-xs font-bold uppercase tracking-wider text-[#16161D] flex items-center gap-1.5">
                      <Paperclip className="w-3.5 h-3.5 text-[#D9468F]" />
                      Attachments ({data.message.attachments.length}) · List-Only Safety Mode
                    </h3>
                    <span className="text-[11px] text-[#6F6C7A]">
                      Attachments are never downloaded, opened, or executed here.
                    </span>
                  </div>

                  <div className="divide-y divide-[#EFE8DC] rounded-xl bg-[#FFFDF9] border border-[#E5DDD0]">
                    {data.message.attachments.map((att, idx) => (
                      <div
                        key={`${att.filename}_${idx}`}
                        className="px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs"
                      >
                        <div className="min-w-0">
                          <div className="font-semibold text-[#16161D] break-all">
                            {att.filename}
                          </div>
                          <div className="text-[11px] font-mono text-[#6F6C7A]">
                            {att.mimeType} · {formatBytes(att.size)}
                            {att.sha256 ? ` · SHA-256 ${att.sha256.slice(0, 12)}…` : ''}
                          </div>
                        </div>
                        <span className="px-2 py-0.5 rounded-md bg-[#FAF6F0] border border-[#E5DDD0] text-[10px] font-semibold text-[#6F6C7A]">
                          View in Gmail to download
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Privacy & Read-Only Footer */}
              <div className="p-3.5 rounded-2xl bg-[#FAF6F0] border border-[#E5DDD0] text-[11px] text-[#464451] flex items-start gap-2">
                <Lock className="w-4 h-4 text-[#B52A70] shrink-0 mt-0.5" />
                <div>
                  Email content is fetched only when you open an email, kept in memory, and never stored.
                  Read-only <code className="font-mono">gmail.readonly</code> mode: AegisNotify cannot send, delete, archive, label, or modify any email.
                </div>
              </div>
            </>
          ) : null}
        </div>
      </div>

      {/* Confirm Before Opening External Link Modal */}
      {confirmLink && (
        <div
          className="fixed inset-0 z-[60] flex items-center justify-center bg-[#16161D]/70 p-4"
          role="dialog"
          aria-modal="true"
          aria-label="Confirm External Link"
        >
          <div className="w-full max-w-md rounded-2xl bg-[#FFFDF9] border border-[#E5DDD0] shadow-2xl p-5 space-y-4">
            <div className="flex items-start gap-3">
              <div
                className={`w-9 h-9 rounded-xl flex items-center justify-center shrink-0 ${
                  confirmLink.flags.length > 0
                    ? 'bg-rose-100 text-rose-800'
                    : 'bg-amber-100 text-amber-800'
                }`}
              >
                <ExternalLink className="w-4 h-4" />
              </div>
              <div>
                <h4 className="text-sm font-display font-bold text-[#16161D]">
                  Open External Link in New Tab?
                </h4>
                <p className="text-xs text-[#6F6C7A] mt-0.5">
                  Verify the real destination domain before continuing.
                </p>
              </div>
            </div>

            <div className="p-3 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] space-y-1.5 text-xs">
              <div className="text-[11px] text-[#6F6C7A]">Real Destination URL:</div>
              <div className="font-mono text-[11px] text-[#16161D] break-all font-semibold">
                {confirmLink.href}
              </div>
              {confirmLink.displayText && confirmLink.displayText !== confirmLink.href && (
                <div className="text-[11px] text-[#6F6C7A]">
                  Visible link text: <span className="text-[#16161D]">{confirmLink.displayText}</span>
                </div>
              )}
            </div>

            {confirmLink.flags.length > 0 && (
              <div className="p-3 rounded-xl bg-rose-50 border border-rose-200 text-xs text-rose-900 space-y-1">
                <div className="font-bold">Warning signs on this link:</div>
                <ul className="list-disc pl-4 space-y-0.5 text-[11px]">
                  {confirmLink.flags.map((f) => (
                    <li key={f}>{f}</li>
                  ))}
                </ul>
              </div>
            )}

            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setConfirmLink(null)}
                className="px-3.5 py-2 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-xs font-semibold text-[#464451] cursor-pointer"
              >
                Cancel
              </button>
              <a
                href={confirmLink.href}
                target="_blank"
                rel="noopener noreferrer"
                onClick={() => setConfirmLink(null)}
                className={`px-3.5 py-2 rounded-xl text-xs font-semibold text-white inline-flex items-center gap-1.5 ${
                  confirmLink.flags.length > 0
                    ? 'bg-rose-700 hover:bg-rose-800'
                    : 'bg-[#16161D] hover:bg-[#2A2A35]'
                }`}
              >
                Open in New Tab
                <ExternalLink className="w-3 h-3" />
              </a>
            </div>
          </div>
        </div>
      )}

      {/* Explicit Opt-In AI Analysis Confirmation (Redacts OTPs/Passwords/Keys First) */}
      {showAiConfirm && data && aiRedactedPreview && onAskAiAboutEmail && (
        <div
          className="fixed inset-0 z-[60] flex items-center justify-center bg-[#16161D]/70 p-4"
          role="dialog"
          aria-modal="true"
          aria-label="Confirm AI Email Analysis"
        >
          <div className="w-full max-w-lg rounded-2xl bg-[#FFFDF9] border border-[#E5DDD0] shadow-2xl p-5 space-y-4">
            <div className="flex items-start gap-3">
              <div className="w-9 h-9 rounded-xl bg-[#FCECF4] text-[#9A1E5B] flex items-center justify-center shrink-0">
                <Bot className="w-5 h-5" />
              </div>
              <div>
                <h4 className="text-sm font-display font-bold text-[#16161D]">
                  Ask AI to Analyze This Email?
                </h4>
                <p className="text-xs text-[#6F6C7A] mt-0.5">
                  Zero auto-send: email text is only sent when you confirm below.
                </p>
              </div>
            </div>

            <div className="p-3 rounded-xl bg-amber-50 border border-amber-200 text-xs text-amber-950">
              <strong>Automatic redaction applied:</strong>{' '}
              {aiRedactedPreview.redactionCount > 0
                ? `${aiRedactedPreview.redactionCount} sensitive token(s) (OTP/password/API key) were automatically scrubbed before preview.`
                : 'Checked for OTP codes, passwords, API keys, and tokens.'}{' '}
              Review the preview below before sending to the server-side AI Assistant.
            </div>

            <div className="p-3 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-[11px] font-mono text-[#16161D] max-h-44 overflow-y-auto whitespace-pre-wrap break-words">
              {aiRedactedPreview.redactedText.slice(0, 1200)}
              {aiRedactedPreview.redactedText.length > 1200 ? '\n…(truncated)' : ''}
            </div>

            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowAiConfirm(false)}
                className="px-3.5 py-2 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-xs font-semibold text-[#464451] cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => {
                  onAskAiAboutEmail({
                    id: data.message.id,
                    title: `Email Analysis · ${data.message.subject}`,
                    body: aiRedactedPreview.redactedText.slice(0, 2400),
                    sourceAppName: 'Gmail',
                    priority: data.risk.riskLevel === 'HIGH' ? 'CRITICAL' : 'MEDIUM',
                  });
                  setShowAiConfirm(false);
                  setData(null);
                  onClose();
                }}
                className="px-4 py-2 rounded-xl bg-[#D9468F] hover:bg-[#B52A70] text-white text-xs font-semibold cursor-pointer"
              >
                Send Redacted Email to AI
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
