/**
 * Stateless on-demand Gmail full message reader proxy (STRICTLY READ-ONLY).
 *
 * Privacy guarantees:
 * - Fetches `users.messages.get?format=full` ONLY when the user explicitly clicks an email.
 * - Parses headers, text/HTML body, and attachment metadata transiently in memory.
 * - NEVER logs, caches, or persists email bodies or attachment contents to Firestore, disk, or DB.
 * - Optional threat intel (Google Safe Browsing + VirusTotal SHA-256 hash lookup) runs
 *   server-side ONLY when env keys exist, and NEVER uploads attachment files.
 */

import crypto from 'crypto';
import { authenticateUserRequest } from '../../../../../../lib/auth/requestAuth.js';
import { enforceRateLimit } from '../../../../../../lib/queue/worker.js';
import {
  classifyGmailApiError,
  fetchGmailJsonWithBackoff,
  resolveServerGmailAccessToken,
} from '../../../../../../lib/integrations/gmailOAuthService.js';
import { parseFullGmailMessage } from '../../../../../../lib/integrations/gmailMessageParser.js';
import { analyzeEmailRisk } from '../../../../../../lib/integrations/emailThreatAnalyzer.js';
import {
  checkHashesWithVirusTotal,
  checkUrlsWithSafeBrowsing,
  getThreatIntelConfigStatus,
} from '../../../../../../lib/integrations/threatIntelService.js';

const SAFE_GMAIL_ID_RE = /^[a-zA-Z0-9_-]{4,128}$/;
const MAX_HASH_ATTACHMENT_BYTES = 5 * 1024 * 1024; // 5 MB safety cap for in-memory SHA-256 hashing

function extractHeaderGoogleToken(request: Request): string | null {
  const token = (request.headers.get('x-google-access-token') || '').trim();
  if (!token || token.length < 16 || /[\r\n]/.test(token)) {
    return null;
  }
  return token;
}

async function resolveActiveGmailToken(
  userId: string,
  request: Request
): Promise<{ accessToken: string; tokenSource: 'server_pkce' | 'browser_session' } | null> {
  const headerTok = extractHeaderGoogleToken(request);
  if (headerTok) {
    return { accessToken: headerTok, tokenSource: 'browser_session' };
  }
  const serverTok = await resolveServerGmailAccessToken(userId);
  if (serverTok?.accessToken) {
    return { accessToken: serverTok.accessToken, tokenSource: 'server_pkce' };
  }
  return null;
}

function decodeBase64UrlToBuffer(data: string): Buffer {
  const normalized = data.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (normalized.length % 4)) % 4;
  return Buffer.from(normalized + '='.repeat(padLen), 'base64');
}

export async function GET(request: Request, context?: { params?: { id?: string } }) {
  const auth = authenticateUserRequest(request);
  if (!auth.ok || !auth.user) {
    return auth.response!;
  }

  const rate = await enforceRateLimit(`gmail_reader:${auth.user.userId}`, 45, 60);
  if (!rate.allowed) {
    return Response.json(
      {
        success: false,
        diagnosis: 'rate_limited',
        googleReason: 'gateway_rate_limit',
        message: 'Too many email open requests. Please wait a moment and try again.',
      },
      { status: 429 }
    );
  }

  const messageId = String(context?.params?.id || '').trim();
  if (!SAFE_GMAIL_ID_RE.test(messageId)) {
    return Response.json(
      {
        success: false,
        message: 'Invalid Gmail message ID.',
      },
      { status: 400 }
    );
  }

  let resolved: { accessToken: string; tokenSource: 'server_pkce' | 'browser_session' } | null = null;
  try {
    resolved = await resolveActiveGmailToken(auth.user.userId, request);
  } catch (err: any) {
    return Response.json(
      {
        success: false,
        needsGmailAuth: true,
        diagnosis: 'token_expired',
        httpStatus: err?.httpStatus || 401,
        googleReason: err?.googleReason || 'invalid_grant',
        message: err?.message || 'Gmail token expired. Please reconnect Gmail.',
      },
      { status: 401 }
    );
  }

  if (!resolved) {
    return Response.json(
      {
        success: false,
        needsGmailAuth: true,
        diagnosis: 'disconnected',
        message: 'Please connect Gmail (read-only) to read this email.',
      },
      { status: 401 }
    );
  }

  try {
    const rawRes = await fetchGmailJsonWithBackoff(
      resolved.accessToken,
      `/messages/${encodeURIComponent(messageId)}?format=full`
    );

    if (!rawRes.ok || !rawRes.data) {
      const diag = classifyGmailApiError(rawRes.status, rawRes.data);
      return Response.json(
        {
          success: false,
          needsGmailAuth: diag.httpStatus === 401,
          diagnosis: diag.diagnosis,
          httpStatus: diag.httpStatus,
          googleReason: diag.googleReason,
          consoleAction: diag.consoleAction,
          message: diag.userMessage,
        },
        { status: diag.httpStatus >= 400 && diag.httpStatus < 600 ? diag.httpStatus : 500 }
      );
    }

    // Parse transiently in memory — never logged, never saved
    const parsed = parseFullGmailMessage(rawRes.data);
    let risk = analyzeEmailRisk({
      from: parsed.from,
      replyTo: parsed.replyTo || undefined,
      returnPath: parsed.returnPath || undefined,
      subject: parsed.subject,
      snippet: parsed.snippet,
      textBody: parsed.textBody,
      htmlBody: parsed.htmlBody,
      labelIds: parsed.labelIds,
      authenticationResults: parsed.authenticationResults || undefined,
      receivedSpf: parsed.receivedSpf || undefined,
      dkimSignature: parsed.dkimSignature || undefined,
      attachments: parsed.attachments,
      isFullAnalysis: true,
    });

    const intelCfg = getThreatIntelConfigStatus();
    let safeBrowsingChecked = false;
    let virusTotalChecked = false;
    const intelFindings = [];

    // Optional server-only Google Safe Browsing lookup on extracted links
    if (intelCfg.safeBrowsingEnabled && risk.extractedLinks.length > 0) {
      const sb = await checkUrlsWithSafeBrowsing(risk.extractedLinks.map((l) => l.href));
      safeBrowsingChecked = sb.checked;
      intelFindings.push(...sb.findings);
    }

    // Optional server-only VirusTotal SHA-256 hash lookup (NEVER uploads file content!)
    if (intelCfg.virusTotalEnabled && parsed.attachments.length > 0) {
      const hashesToCheck: Array<{ filename: string; sha256: string }> = [];
      for (const att of parsed.attachments.slice(0, 3)) {
        if (!att.attachmentId || att.size > MAX_HASH_ATTACHMENT_BYTES) continue;
        const attRes = await fetchGmailJsonWithBackoff(
          resolved.accessToken,
          `/messages/${encodeURIComponent(messageId)}/attachments/${encodeURIComponent(att.attachmentId)}`
        );
        if (attRes.ok && typeof attRes.data?.data === 'string') {
          const buf = decodeBase64UrlToBuffer(attRes.data.data);
          const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
          // Immediately clear buffer reference so raw bytes are never retained
          buf.fill(0);
          att.sha256 = sha256;
          hashesToCheck.push({ filename: att.filename, sha256 });
        }
      }
      if (hashesToCheck.length > 0) {
        const vt = await checkHashesWithVirusTotal(hashesToCheck);
        virusTotalChecked = vt.checked;
        intelFindings.push(...vt.findings);
      }
    }

    if (intelFindings.length > 0) {
      risk = analyzeEmailRisk({
        from: parsed.from,
        replyTo: parsed.replyTo || undefined,
        returnPath: parsed.returnPath || undefined,
        subject: parsed.subject,
        snippet: parsed.snippet,
        textBody: parsed.textBody,
        htmlBody: parsed.htmlBody,
        labelIds: parsed.labelIds,
        authenticationResults: parsed.authenticationResults || undefined,
        receivedSpf: parsed.receivedSpf || undefined,
        dkimSignature: parsed.dkimSignature || undefined,
        attachments: parsed.attachments,
        threatIntelFindings: intelFindings,
        isFullAnalysis: true,
      });
    }

    return Response.json(
      {
        success: true,
        data: {
          message: {
            id: parsed.id,
            threadId: parsed.threadId,
            from: parsed.from,
            replyTo: parsed.replyTo,
            to: parsed.to,
            date: parsed.date,
            subject: parsed.subject,
            snippet: parsed.snippet,
            internalDateMs: parsed.internalDateMs,
            labelIds: parsed.labelIds,
            textBody: parsed.textBody,
            htmlBody: parsed.htmlBody,
            attachments: parsed.attachments.map((a) => ({
              filename: a.filename,
              mimeType: a.mimeType,
              size: a.size,
              sha256: a.sha256,
            })),
          },
          risk,
          threatIntel: {
            safeBrowsingEnabled: intelCfg.safeBrowsingEnabled,
            safeBrowsingChecked,
            virusTotalEnabled: intelCfg.virusTotalEnabled,
            virusTotalChecked,
          },
        },
      },
      {
        headers: {
          'Cache-Control': 'no-store, private, max-age=0',
        },
      }
    );
  } catch (err: any) {
    return Response.json(
      {
        success: false,
        message: err?.message || 'Unable to load this email right now.',
      },
      { status: 500 }
    );
  }
}
