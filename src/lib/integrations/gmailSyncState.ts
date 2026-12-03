/**
 * Pure, single-source-of-truth state machine for Gmail Read-Only Sync UI.
 * All badges, status messages, banners, and action availability derive strictly
 * from this state so contradictory UI states (e.g., "Connected" + "Ready to Connect"
 * + "HTTP 401") are impossible.
 */

export type GmailSyncState =
  | 'disconnected'
  | 'connecting'
  | 'verifying'
  | 'connected'
  | 'token_expired'
  | 'error';

export const GMAIL_READONLY_SCOPE_URI = 'https://www.googleapis.com/auth/gmail.readonly';

export interface GmailSyncSnapshot {
  state: GmailSyncState;
  email: string | null;
  tokenSource: 'server_pkce' | 'browser_session' | 'none';
  oauthServerConfigured: boolean;
  redirectUri: string;
  statusMessage: string | null;
  errorMessage: string | null;
  nonBlockingNotice?: string | null;
  noticeHttpStatus?: number;
  noticeReason?: string;
  retryCount?: number;
  retriesExhausted?: boolean;
  expiresAtMs?: number | null;
  lastVerifiedAtMs?: number | null;
  httpStatus?: number;
  googleReason?: string;
  consoleAction?: string;
}

export interface DerivedGmailUiPresentation {
  headerBadgeText: string;
  headerBadgeTone: 'emerald' | 'amber' | 'rose' | 'neutral';
  headerDotPulse: boolean;
  statusCardLabel: string;
  statusCardDescription: string;
  showSuccessBanner: boolean;
  successBannerText: string | null;
  showErrorBanner: boolean;
  errorBannerText: string | null;
  showNonBlockingNotice: boolean;
  nonBlockingNoticeText: string | null;
  isConnectedView: boolean;
  isBusy: boolean;
  primaryButtonLabel: string;
}

export function hasGmailReadonlyScope(scopeString: string | null | undefined): boolean {
  if (!scopeString || typeof scopeString !== 'string') return false;
  const tokens = scopeString
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  return tokens.includes(GMAIL_READONLY_SCOPE_URI);
}

export function createInitialGmailSnapshot(hasToken: boolean, email: string | null): GmailSyncSnapshot {
  return {
    state: hasToken ? 'connected' : 'disconnected',
    email: hasToken ? email : null,
    tokenSource: hasToken ? 'browser_session' : 'none',
    oauthServerConfigured: false,
    redirectUri: '',
    statusMessage: null,
    errorMessage: null,
    nonBlockingNotice: null,
    retryCount: 0,
    retriesExhausted: false,
    expiresAtMs: null,
    lastVerifiedAtMs: null,
  };
}

const DEFAULT_TOKEN_EXPIRED_MESSAGE = 'Session expired — click Reconnect Gmail to continue.';

function normalizeTokenExpiredMessage(raw: string | null | undefined): string {
  const msg = String(raw || '').trim();
  if (!msg) return DEFAULT_TOKEN_EXPIRED_MESSAGE;
  // Guard against leaking disconnected/initial-connect messages into a token_expired banner
  if (/^connect gmail with read-only|^please connect gmail first/i.test(msg)) {
    return DEFAULT_TOKEN_EXPIRED_MESSAGE;
  }
  return msg;
}

function normalizeTokenExpiredReason(raw: string | null | undefined): string {
  const reason = String(raw || '').trim();
  if (!reason || reason.toLowerCase() === 'disconnected') {
    return 'token_expired';
  }
  return reason;
}

export function transitionGmailSnapshot(
  prev: GmailSyncSnapshot,
  next: Partial<GmailSyncSnapshot> & { state: GmailSyncState }
): GmailSyncSnapshot {
  const nextState = next.state;

  // Enforce invariants:
  // - Connecting / verifying / connected ALWAYS clear stale error fields
  // - Disconnected / token_expired / error ALWAYS clear stale success/verifying banners
  if (nextState === 'connecting' || nextState === 'verifying' || nextState === 'connected') {
    const resolvedNotice =
      next.nonBlockingNotice !== undefined
        ? next.nonBlockingNotice
        : nextState === 'connected'
        ? null
        : prev.nonBlockingNotice ?? null;
    const noticeCleared = !resolvedNotice;
    return {
      ...prev,
      ...next,
      state: nextState,
      errorMessage: null,
      httpStatus: undefined,
      googleReason: undefined,
      consoleAction: undefined,
      nonBlockingNotice: resolvedNotice,
      noticeHttpStatus: noticeCleared ? undefined : next.noticeHttpStatus ?? prev.noticeHttpStatus,
      noticeReason: noticeCleared ? undefined : next.noticeReason ?? prev.noticeReason,
      retryCount: noticeCleared ? 0 : next.retryCount ?? prev.retryCount ?? 0,
      retriesExhausted: noticeCleared ? false : next.retriesExhausted ?? prev.retriesExhausted ?? false,
    };
  }

  if (nextState === 'token_expired') {
    return {
      ...prev,
      ...next,
      state: 'token_expired',
      statusMessage: null,
      nonBlockingNotice: null,
      noticeHttpStatus: undefined,
      noticeReason: undefined,
      retryCount: 0,
      retriesExhausted: false,
      httpStatus: next.httpStatus || 401,
      googleReason: normalizeTokenExpiredReason(next.googleReason),
      errorMessage: normalizeTokenExpiredMessage(next.errorMessage),
    };
  }

  if (nextState === 'error') {
    return {
      ...prev,
      ...next,
      state: 'error',
      statusMessage: null,
      nonBlockingNotice: null,
      noticeHttpStatus: undefined,
      noticeReason: undefined,
      retryCount: 0,
      retriesExhausted: false,
    };
  }

  // disconnected
  return {
    ...prev,
    ...next,
    state: 'disconnected',
    email: null,
    tokenSource: 'none',
    expiresAtMs: null,
    lastVerifiedAtMs: null,
    nonBlockingNotice: null,
    noticeHttpStatus: undefined,
    noticeReason: undefined,
    retryCount: 0,
    retriesExhausted: false,
    errorMessage: next.errorMessage ?? null,
    httpStatus: next.errorMessage ? next.httpStatus : undefined,
    googleReason: next.errorMessage ? next.googleReason : undefined,
    consoleAction: next.errorMessage ? next.consoleAction : undefined,
  };
}

export function deriveGmailUiState(snap: GmailSyncSnapshot): DerivedGmailUiPresentation {
  const notice = snap.nonBlockingNotice || null;
  switch (snap.state) {
    case 'connected':
      return {
        headerBadgeText: `Connected · ${snap.email || 'Gmail'}`,
        headerBadgeTone: 'emerald',
        headerDotPulse: true,
        statusCardLabel: 'Connected (Read-Only)',
        statusCardDescription:
          snap.statusMessage ||
          `Connected to ${snap.email || 'Gmail'} with least-privilege read-only access.`,
        showSuccessBanner: Boolean(snap.statusMessage),
        successBannerText: snap.statusMessage,
        showErrorBanner: false,
        errorBannerText: null,
        showNonBlockingNotice: Boolean(notice),
        nonBlockingNoticeText: notice,
        isConnectedView: true,
        isBusy: false,
        primaryButtonLabel: 'Connect Gmail with Google',
      };

    case 'connecting':
      return {
        headerBadgeText: 'Connecting...',
        headerBadgeTone: 'amber',
        headerDotPulse: true,
        statusCardLabel: 'Connecting...',
        statusCardDescription:
          snap.statusMessage || 'Waiting for Google sign-in consent (gmail.readonly)...',
        showSuccessBanner: Boolean(snap.statusMessage),
        successBannerText: snap.statusMessage,
        showErrorBanner: false,
        errorBannerText: null,
        showNonBlockingNotice: false,
        nonBlockingNoticeText: null,
        isConnectedView: false,
        isBusy: true,
        primaryButtonLabel: 'Connecting Gmail...',
      };

    case 'verifying':
      return {
        headerBadgeText: 'Verifying Gmail API...',
        headerBadgeTone: 'amber',
        headerDotPulse: true,
        statusCardLabel: 'Verifying Gmail API...',
        statusCardDescription:
          snap.statusMessage || 'Checking gmail.readonly permission and syncing inbox metadata...',
        showSuccessBanner: Boolean(snap.statusMessage),
        successBannerText: snap.statusMessage,
        showErrorBanner: false,
        errorBannerText: null,
        showNonBlockingNotice: false,
        nonBlockingNoticeText: null,
        isConnectedView: false,
        isBusy: true,
        primaryButtonLabel: 'Verifying Gmail...',
      };

    case 'token_expired':
      return {
        headerBadgeText: 'Session Expired',
        headerBadgeTone: 'rose',
        headerDotPulse: false,
        statusCardLabel: 'Token Expired',
        statusCardDescription:
          snap.errorMessage ||
          'Your Gmail access token expired or was revoked. Click Reconnect Gmail below.',
        showSuccessBanner: false,
        successBannerText: null,
        showErrorBanner: true,
        errorBannerText:
          snap.errorMessage ||
          'Your Gmail access token expired or was revoked. Click Reconnect Gmail to resume read-only syncing.',
        showNonBlockingNotice: false,
        nonBlockingNoticeText: null,
        isConnectedView: false,
        isBusy: false,
        primaryButtonLabel: 'Reconnect Gmail with Google',
      };

    case 'error':
      return {
        headerBadgeText: snap.googleReason === 'scope_missing'
          ? 'Scope Missing (403)'
          : snap.googleReason === 'api_not_enabled'
          ? 'Gmail API Not Enabled (403)'
          : snap.googleReason === 'not_test_user'
          ? 'User Not in Test Users (403)'
          : snap.httpStatus
          ? `Gmail Error (HTTP ${snap.httpStatus})`
          : 'Connection Error',
        headerBadgeTone: 'rose',
        headerDotPulse: false,
        statusCardLabel: snap.googleReason === 'scope_missing'
          ? 'Scope Missing'
          : snap.googleReason === 'api_not_enabled'
          ? 'Gmail API Not Enabled'
          : snap.googleReason === 'not_test_user'
          ? 'User Not in Test Users'
          : 'Connection Error',
        statusCardDescription:
          snap.errorMessage || 'Gmail verification failed. Review the error details below and try again.',
        showSuccessBanner: false,
        successBannerText: null,
        showErrorBanner: true,
        errorBannerText: snap.errorMessage || 'Unable to verify Gmail connection.',
        showNonBlockingNotice: false,
        nonBlockingNoticeText: null,
        isConnectedView: false,
        isBusy: false,
        primaryButtonLabel: 'Retry Connect Gmail with Google',
      };

    case 'disconnected':
    default:
      return {
        headerBadgeText: 'Ready to Connect',
        headerBadgeTone: 'neutral',
        headerDotPulse: false,
        statusCardLabel: 'Ready to Connect',
        statusCardDescription:
          snap.statusMessage ||
          (snap.oauthServerConfigured
            ? 'Gmail is ready to connect. Click Connect Gmail with Google for instant read-only syncing (or use optional Server OAuth for background refresh).'
            : 'Gmail is ready to connect directly with your Google account (read-only). Click "Connect Gmail with Google" below to start syncing immediately.'),
        showSuccessBanner: Boolean(snap.statusMessage),
        successBannerText: snap.statusMessage,
        showErrorBanner: Boolean(snap.errorMessage),
        errorBannerText: snap.errorMessage,
        showNonBlockingNotice: false,
        nonBlockingNoticeText: null,
        isConnectedView: false,
        isBusy: false,
        primaryButtonLabel: 'Connect Gmail with Google',
      };
  }
}
