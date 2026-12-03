import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createInitialGmailSnapshot,
  transitionGmailSnapshot,
  deriveGmailUiState,
  hasGmailReadonlyScope,
  GMAIL_READONLY_SCOPE_URI,
} from '../gmailSyncState';

test('Gmail state machine never shows contradictory success and error banners simultaneously', () => {
  const initial = createInitialGmailSnapshot(false, null);
  const ui0 = deriveGmailUiState(initial);
  assert.equal(ui0.headerBadgeText, 'Ready to Connect');
  assert.equal(ui0.isConnectedView, false);
  assert.equal(ui0.showErrorBanner, false);

  const connecting = transitionGmailSnapshot(initial, {
    state: 'connecting',
    statusMessage: 'Opening Google consent popup...',
  });
  assert.equal(deriveGmailUiState(connecting).headerBadgeText, 'Connecting...');
  assert.equal(deriveGmailUiState(connecting).showErrorBanner, false);

  const verifying = transitionGmailSnapshot(connecting, {
    state: 'verifying',
    email: 'user@gmail.com',
    statusMessage: 'Verifying Gmail API and syncing inbox...',
  });
  const uiVerifying = deriveGmailUiState(verifying);
  assert.equal(uiVerifying.headerBadgeText, 'Verifying Gmail API...');
  assert.equal(uiVerifying.statusCardLabel, 'Verifying Gmail API...');
  assert.equal(uiVerifying.showErrorBanner, false);

  // Transition to token_expired clears stale green "Verifying..." banner
  const expired = transitionGmailSnapshot(verifying, {
    state: 'token_expired',
    httpStatus: 401,
    googleReason: 'invalid_grant',
    errorMessage: 'Session expired. Reconnect Gmail.',
  });
  const uiExpired = deriveGmailUiState(expired);
  assert.equal(uiExpired.showSuccessBanner, false);
  assert.equal(uiExpired.successBannerText, null);
  assert.equal(uiExpired.showErrorBanner, true);
  assert.equal(uiExpired.headerBadgeText, 'Session Expired');
  assert.equal(uiExpired.primaryButtonLabel, 'Reconnect Gmail with Google');

  // Reconnecting and reaching connected clears stale error fields
  const connected = transitionGmailSnapshot(expired, {
    state: 'connected',
    email: 'user@gmail.com',
    tokenSource: 'browser_session',
    statusMessage: 'Synced 3 unread emails.',
  });
  const uiConnected = deriveGmailUiState(connected);
  assert.equal(uiConnected.isConnectedView, true);
  assert.equal(uiConnected.showErrorBanner, false);
  assert.equal(uiConnected.errorBannerText, null);
  assert.equal(uiConnected.headerBadgeText, 'Connected · user@gmail.com');
  assert.equal(uiConnected.statusCardLabel, 'Connected (Read-Only)');
});

test('hasGmailReadonlyScope validates exact gmail.readonly scope token', () => {
  assert.equal(hasGmailReadonlyScope(GMAIL_READONLY_SCOPE_URI), true);
  assert.equal(
    hasGmailReadonlyScope(`openid email profile ${GMAIL_READONLY_SCOPE_URI}`),
    true
  );
  assert.equal(hasGmailReadonlyScope('openid email profile'), false);
  assert.equal(hasGmailReadonlyScope(''), false);
  assert.equal(hasGmailReadonlyScope(null), false);
});

test('token_expired state NEVER displays disconnected reason or Connect Gmail banner', () => {
  const base = createInitialGmailSnapshot(true, 'tushar@gmail.com');
  const expired = transitionGmailSnapshot(base, {
    state: 'token_expired',
    httpStatus: 401,
    googleReason: 'disconnected',
    errorMessage: 'Connect Gmail with read-only permission to sync email notifications.',
  });
  assert.equal(expired.state, 'token_expired');
  assert.equal(expired.googleReason, 'token_expired');
  assert.equal(expired.errorMessage, 'Session expired — click Reconnect Gmail to continue.');
  const ui = deriveGmailUiState(expired);
  assert.equal(ui.headerBadgeText, 'Session Expired');
  assert.equal(ui.statusCardLabel, 'Token Expired');
  assert.equal(ui.errorBannerText, 'Session expired — click Reconnect Gmail to continue.');
  assert.equal(ui.showNonBlockingNotice, false);
  assert.equal(ui.showSuccessBanner, false);
});
