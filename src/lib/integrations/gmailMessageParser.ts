/**
 * Pure MIME parser for Gmail API v1 `users.messages.get?format=full` responses.
 * Runs transiently in memory — never writes bodies to disk, logs, or databases.
 */

import type { EmailAttachmentSummary } from './emailThreatAnalyzer.js';

export interface ParsedFullGmailMessage {
  id: string;
  threadId: string;
  from: string;
  replyTo: string;
  returnPath: string;
  to: string;
  date: string;
  subject: string;
  snippet: string;
  internalDateMs: number;
  labelIds: string[];
  authenticationResults: string;
  receivedSpf: string;
  dkimSignature: string;
  textBody: string;
  htmlBody: string;
  attachments: EmailAttachmentSummary[];
}

function decodeBase64UrlUtf8(data: string | undefined): string {
  if (!data || typeof data !== 'string') return '';
  try {
    const normalized = data.replace(/-/g, '+').replace(/_/g, '/');
    const padLen = (4 - (normalized.length % 4)) % 4;
    const padded = normalized + '='.repeat(padLen);
    if (typeof Buffer !== 'undefined') {
      return Buffer.from(padded, 'base64').toString('utf8');
    }
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  } catch {
    return '';
  }
}

function getHeaderValue(headers: Array<{ name?: string; value?: string }>, name: string): string {
  const target = name.toLowerCase();
  const found = headers.find((h) => String(h?.name || '').toLowerCase() === target);
  return String(found?.value || '').trim();
}

export function parseFullGmailMessage(raw: any): ParsedFullGmailMessage {
  const payload = raw?.payload || {};
  const headers: Array<{ name?: string; value?: string }> = Array.isArray(payload.headers)
    ? payload.headers
    : [];

  const textParts: string[] = [];
  const htmlParts: string[] = [];
  const attachments: EmailAttachmentSummary[] = [];

  const walkPart = (part: any, depth = 0) => {
    if (!part || depth > 12) return;
    const mimeType = String(part.mimeType || '').toLowerCase();
    const filename = String(part.filename || '').trim();
    const body = part.body || {};

    if (filename) {
      attachments.push({
        filename: filename.slice(0, 260),
        mimeType: mimeType || 'application/octet-stream',
        size: Number(body.size) || 0,
        attachmentId: typeof body.attachmentId === 'string' ? body.attachmentId : undefined,
      });
    } else if (mimeType === 'text/plain' && body.data) {
      const decoded = decodeBase64UrlUtf8(body.data);
      if (decoded.trim()) textParts.push(decoded);
    } else if (mimeType === 'text/html' && body.data) {
      const decoded = decodeBase64UrlUtf8(body.data);
      if (decoded.trim()) htmlParts.push(decoded);
    }

    if (Array.isArray(part.parts)) {
      for (const child of part.parts) {
        walkPart(child, depth + 1);
      }
    }
  };

  walkPart(payload, 0);

  // Fallback for single-part messages with empty mimeType
  if (textParts.length === 0 && htmlParts.length === 0 && payload?.body?.data) {
    const decoded = decodeBase64UrlUtf8(payload.body.data);
    if (decoded.trim()) {
      if (/<html|<body|<div|<p\b/i.test(decoded)) {
        htmlParts.push(decoded);
      } else {
        textParts.push(decoded);
      }
    }
  }

  const snippet = String(raw?.snippet || '')
    .replace(/&#39;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .trim();

  return {
    id: String(raw?.id || ''),
    threadId: String(raw?.threadId || ''),
    from: getHeaderValue(headers, 'From') || 'Unknown Sender',
    replyTo: getHeaderValue(headers, 'Reply-To'),
    returnPath: getHeaderValue(headers, 'Return-Path'),
    to: getHeaderValue(headers, 'To'),
    date: getHeaderValue(headers, 'Date'),
    subject: getHeaderValue(headers, 'Subject') || '(No Subject)',
    snippet,
    internalDateMs: Number(raw?.internalDate) || Date.now(),
    labelIds: Array.isArray(raw?.labelIds) ? raw.labelIds.map(String) : [],
    authenticationResults: getHeaderValue(headers, 'Authentication-Results'),
    receivedSpf: getHeaderValue(headers, 'Received-SPF'),
    dkimSignature: getHeaderValue(headers, 'DKIM-Signature'),
    textBody: textParts.join('\n\n').slice(0, 120_000),
    htmlBody: htmlParts.join('\n').slice(0, 180_000),
    attachments,
  };
}
