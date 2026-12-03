import {
  consumeGmailPkceState,
  exchangeGmailCodeAndStoreEncrypted,
} from '../../../../../../lib/integrations/gmailOAuthService.js';

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderCallbackHandoffPage(opts: {
  ok: boolean;
  title: string;
  message: string;
  returnUrl: string;
  returnLabel: string;
  autoRedirect: boolean;
}): Response {
  const safeTitle = escapeHtml(opts.title);
  const safeMsg = escapeHtml(opts.message);
  const safeUrl = escapeHtml(opts.returnUrl);
  const safeLabel = escapeHtml(opts.returnLabel);
  const metaRefresh = opts.autoRedirect
    ? `<meta http-equiv="refresh" content="1;url=${safeUrl}" />`
    : '';
  const badgeColor = opts.ok ? '#047857' : '#be123c';
  const badgeBg = opts.ok ? '#ecfdf5' : '#fff1f2';
  const badgeText = opts.ok ? 'Gmail Connected' : 'Connection Interrupted';

  const html = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width,initial-scale=1" />
    ${metaRefresh}
    <title>${safeTitle} · AegisNotify</title>
    <style>
      body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; padding:20px; background:#FAF6F0; color:#16161D; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; }
      .card { max-width:460px; width:100%; background:#FFFDF9; border:1px solid #E5DDD0; border-radius:24px; padding:28px; box-shadow:0 16px 40px rgba(22,22,29,0.08); }
      .badge { display:inline-block; padding:4px 12px; border-radius:999px; font-size:12px; font-weight:700; color:${badgeColor}; background:${badgeBg}; margin-bottom:14px; }
      h1 { margin:0 0 8px; font-size:20px; line-height:1.3; }
      p { margin:0 0 20px; font-size:14px; line-height:1.55; color:#464451; }
      .actions { display:flex; flex-wrap:wrap; gap:10px; }
      .btn-primary { display:inline-flex; align-items:center; gap:8px; padding:11px 18px; border-radius:12px; background:#16161D; color:#FAF6F0; text-decoration:none; font-size:13px; font-weight:600; }
      .btn-secondary { display:inline-flex; align-items:center; gap:8px; padding:11px 16px; border-radius:12px; background:#FAF6F0; border:1px solid #E5DDD0; color:#16161D; text-decoration:none; font-size:13px; font-weight:600; cursor:pointer; }
    </style>
  </head>
  <body>
    <main class="card">
      <div class="badge">${badgeText}</div>
      <h1>${safeTitle}</h1>
      <p>${safeMsg}</p>
      <div class="actions">
        <a class="btn-primary" href="${safeUrl}">&larr; ${safeLabel}</a>
        <a class="btn-secondary" href="/">Back to Dashboard</a>
      </div>
    </main>
  </body>
</html>`;

  return new Response(html, {
    status: 200,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

function buildReturnUrl(tab: string, params: Record<string, string>): string {
  const qs = new URLSearchParams({ tab, ...params }).toString();
  return `/?${qs}`;
}

export async function GET(request: Request) {
  const url = new URL(request.url);
  const error = url.searchParams.get('error');
  const errorDesc = url.searchParams.get('error_description');
  const state = url.searchParams.get('state') || '';
  const code = url.searchParams.get('code') || '';

  if (error) {
    const returnUrl = buildReturnUrl('gmail', {
      gmail_error: error.slice(0, 64),
      gmail_reason: (errorDesc || error).slice(0, 180),
    });
    return renderCallbackHandoffPage({
      ok: false,
      title: 'Gmail Authorization Was Not Completed',
      message:
        error === 'access_denied'
          ? 'Google declined or cancelled read-only Gmail access. You can return directly to the Gmail page and try again with Google Sign-In.'
          : `Google returned "${errorDesc || error}". Click below to go back to the Gmail page without restarting.`,
      returnUrl,
      returnLabel: 'Back to Gmail Setup',
      autoRedirect: false,
    });
  }

  if (!state || !code) {
    const returnUrl = buildReturnUrl('gmail', {
      gmail_error: 'invalid_callback',
      gmail_reason: 'Missing state or authorization code from Google.',
    });
    return renderCallbackHandoffPage({
      ok: false,
      title: 'Incomplete Gmail Callback',
      message: 'This callback URL is missing the Google authorization code or state parameter. Click below to go back.',
      returnUrl,
      returnLabel: 'Back to Gmail Setup',
      autoRedirect: false,
    });
  }

  const pending = consumeGmailPkceState(state);
  if (!pending) {
    const returnUrl = buildReturnUrl('gmail', {
      gmail_error: 'invalid_state',
      gmail_reason: 'Authorization state expired or invalid. Please click Connect Gmail again.',
    });
    return renderCallbackHandoffPage({
      ok: false,
      title: 'Gmail Session Link Expired',
      message: 'That Google sign-in attempt expired or was already used. Click below to go back and connect again.',
      returnUrl,
      returnLabel: 'Back to Gmail Setup',
      autoRedirect: false,
    });
  }

  const targetTab = pending.returnTab || 'gmail';

  try {
    const result = await exchangeGmailCodeAndStoreEncrypted({
      userId: pending.userId,
      code,
      codeVerifier: pending.codeVerifier,
      redirectUri: pending.redirectUri,
    });

    const returnUrl = buildReturnUrl(targetTab, {
      gmail_connected: '1',
      ...(result.email ? { gmail_email: result.email } : {}),
    });

    return renderCallbackHandoffPage({
      ok: true,
      title: 'Gmail Connected (Read-Only)',
      message: `Connected ${result.email || 'your Gmail inbox'}. Taking you back to AegisNotify now...`,
      returnUrl,
      returnLabel: targetTab === 'settings' ? 'Back to Settings' : 'Back to Gmail Inbox',
      autoRedirect: true,
    });
  } catch (err: any) {
    const reason = String(err?.googleReason || 'token_exchange_failed').slice(0, 64);
    const detail = String(err?.message || 'Unable to complete Gmail OAuth token exchange.').slice(0, 180);
    const returnUrl = buildReturnUrl(targetTab, {
      gmail_error: reason,
      gmail_reason: detail,
    });
    return renderCallbackHandoffPage({
      ok: false,
      title: 'Could Not Complete Gmail Token Exchange',
      message: `${detail} Click below to return cleanly to AegisNotify and try one-click Google Sign-In instead.`,
      returnUrl,
      returnLabel: targetTab === 'settings' ? 'Back to Settings' : 'Back to Gmail Setup',
      autoRedirect: false,
    });
  }
}
