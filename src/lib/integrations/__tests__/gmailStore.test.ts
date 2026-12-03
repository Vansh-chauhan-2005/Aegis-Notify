import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  createGmailStoreInstance,
  dedupeNewGmailMessages,
  isTokenNearExpiry,
  shouldClearTokenOnFailure,
} from '../gmailStore.js';

function makeJsonResponse(body: any, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('gmailStore — persistence, token lifecycle, and alert deduplication', () => {
  it('allows clearing tokens ONLY on explicit disconnect, sign-out, or confirmed 401 after refresh', () => {
    assert.equal(shouldClearTokenOnFailure('explicit_disconnect'), true);
    assert.equal(shouldClearTokenOnFailure('explicit_sign_out'), true);
    assert.equal(shouldClearTokenOnFailure('confirmed_401_after_refresh'), true);

    assert.equal(shouldClearTokenOnFailure('transient_network_error'), false);
    assert.equal(shouldClearTokenOnFailure('server_5xx'), false);
    assert.equal(shouldClearTokenOnFailure('timeout'), false);
    assert.equal(shouldClearTokenOnFailure('rate_limited_429'), false);
    assert.equal(shouldClearTokenOnFailure('component_unmount'), false);
    assert.equal(shouldClearTokenOnFailure('auth_listener_refire'), false);
  });

  it('detects near-expiry tokens cleanly', () => {
    const now = 1_700_000_000_000;
    assert.equal(isTokenNearExpiry(now + 40 * 60_000, now), false);
    assert.equal(isTokenNearExpiry(now + 4 * 60_000, now), true);
    assert.equal(isTokenNearExpiry(now - 1000, now), true);
    assert.equal(isTokenNearExpiry(null, now), false);
  });

  it('deduplicates incoming Gmail messages strictly by Gmail message id', () => {
    const first = dedupeNewGmailMessages(
      [
        { id: 'msg_1', subject: 'Hello' },
        { id: 'msg_2', subject: 'World' },
        { id: 'msg_1', subject: 'Hello duplicate' },
      ],
      []
    );
    assert.deepEqual(
      first.fresh.map((m) => m.id),
      ['msg_1', 'msg_2']
    );

    const second = dedupeNewGmailMessages(
      [
        { id: 'msg_2', subject: 'World' },
        { id: 'msg_3', subject: 'New one' },
      ],
      first.nextSeenIds
    );
    assert.deepEqual(
      second.fresh.map((m) => m.id),
      ['msg_3']
    );
  });

  it('sends X-Google-Access-Token on Check Status and preserves connected state across 5xx/network errors with bounded 3 retries', async () => {
    let serverCallCount = 0;
    const seenHeaders: Array<Record<string, string>> = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.startsWith('https://gmail.googleapis.com/')) {
        // Simulate Google also returning 503 during outage
        return makeJsonResponse({ error: { message: 'Service unavailable', status: 'UNAVAILABLE' } }, 503);
      }

      serverCallCount += 1;
      const hdrs = (init?.headers || {}) as Record<string, string>;
      seenHeaders.push({ ...hdrs });

      if (serverCallCount === 1) {
        return makeJsonResponse({
          success: true,
          data: {
            status: 'connected',
            statusLabel: 'Connected (Read-Only)',
            connected: true,
            tokenSource: 'browser_session',
            oauthServerConfigured: true,
            missingSecrets: [],
            redirectUri: 'https://example.app/api/v1/connect/gmail/callback',
            scope: 'https://www.googleapis.com/auth/gmail.readonly',
            email: 'user@gmail.com',
            historyId: '12345',
            message: 'Connected',
          },
        });
      }

      return makeJsonResponse({ success: false, transient: true, message: 'Google 503' }, 503);
    };

    const store = createGmailStoreInstance({
      fetchImpl: mockFetch,
      getAegisJwt: () => 'jwt_test_token',
      persistToSessionStorage: false,
      enableRetryTimers: false,
    });

    store.setBrowserToken('ya29.valid_test_token_1234567890', 'user@gmail.com', Date.now() + 50 * 60_000);

    // 1. Check Status succeeds and includes X-Google-Access-Token
    const st1 = await store.checkStatus();
    assert.equal(st1?.connected, true);
    assert.equal(store.getState().snapshot.state, 'connected');
    assert.equal(seenHeaders[0]['X-Google-Access-Token'], 'ya29.valid_test_token_1234567890');
    assert.equal(seenHeaders[0]['Authorization'], 'Bearer jwt_test_token');

    // 2. Three transient 503s keep connected state & token, then stop looping at "tap Retry"
    await store.checkStatus({ isAutoRetry: true });
    assert.equal(store.getState().snapshot.state, 'connected');
    assert.equal(store.getState().snapshot.retriesExhausted, false);

    await store.checkStatus({ isAutoRetry: true });
    await store.checkStatus({ isAutoRetry: true });
    await store.checkStatus({ isAutoRetry: true });
    assert.equal(store.getState().snapshot.state, 'connected');
    assert.equal(store.getState().accessToken, 'ya29.valid_test_token_1234567890');
    assert.equal(store.getState().snapshot.retriesExhausted, true);
    assert.match(store.getState().snapshot.nonBlockingNotice || '', /HTTP 503.*tap Retry/);
  });

  it('falls back to direct browser Gmail /profile verification if server status returns disconnected while browser holds a valid token', async () => {
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url === '/api/v1/connect/gmail/status') {
        // Simulate reverse proxy stripping X-Google-Access-Token so server thinks disconnected
        return makeJsonResponse({
          success: true,
          data: {
            status: 'disconnected',
            statusLabel: 'Ready to Connect',
            connected: false,
            tokenSource: 'none',
            oauthServerConfigured: true,
            missingSecrets: [],
            redirectUri: 'https://example.app/api/v1/connect/gmail/callback',
            scope: 'https://www.googleapis.com/auth/gmail.readonly',
            email: null,
            message: 'Ready to connect',
          },
        });
      }
      if (url === 'https://gmail.googleapis.com/gmail/v1/users/me/profile') {
        const hdrs = (init?.headers || {}) as Record<string, string>;
        assert.equal(hdrs.Authorization, 'Bearer ya29.valid_browser_token_1234567890');
        return makeJsonResponse({
          emailAddress: 'tusharattri003@gmail.com',
          historyId: '987654',
          messagesTotal: 42,
        });
      }
      if (url === 'https://oauth2.googleapis.com/tokeninfo') {
        return makeJsonResponse({
          scope: 'openid email https://www.googleapis.com/auth/gmail.readonly',
          expires_in: '3500',
          email: 'tusharattri003@gmail.com',
          aud: '99403811990-test.apps.googleusercontent.com',
        });
      }
      return makeJsonResponse({ error: 'unexpected' }, 404);
    };

    const store = createGmailStoreInstance({
      fetchImpl: mockFetch,
      getAegisJwt: () => 'jwt_test_token',
      persistToSessionStorage: false,
      enableRetryTimers: false,
    });

    store.setBrowserToken('ya29.valid_browser_token_1234567890', 'tusharattri003@gmail.com', Date.now() + 50 * 60_000);
    const st = await store.checkStatus();

    assert.equal(st?.connected, true);
    assert.equal(store.getState().snapshot.state, 'connected');
    assert.equal(store.getState().snapshot.email, 'tusharattri003@gmail.com');
    assert.equal(store.getState().snapshot.nonBlockingNotice, null);
  });

  it('loads inbox directly from Gmail API in browser independent of /api/v1/connect/gmail/status and distinguishes loaded, empty, and error states', async () => {
    let mode: 'loaded' | 'empty' | 'error' = 'loaded';
    const calledUrls: string[] = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      calledUrls.push(url);
      if (url.startsWith('/api/v1/connect/gmail/status')) {
        throw new Error('Server status should NOT be required for loadInbox!');
      }
      const hdrs = (init?.headers || {}) as Record<string, string>;
      assert.equal(hdrs.Authorization, 'Bearer ya29.direct_inbox_token_1234567890');

      if (url.endsWith('/profile')) {
        return makeJsonResponse({ emailAddress: 'tusharattri003@gmail.com', historyId: '555' });
      }
      if (url.includes('/messages?')) {
        if (mode === 'error') {
          return makeJsonResponse({ error: { message: 'Rate limited', status: 'RESOURCE_EXHAUSTED' } }, 429);
        }
        if (mode === 'empty') {
          return makeJsonResponse({ resultSizeEstimate: 0 });
        }
        return makeJsonResponse({ messages: [{ id: 'msg_abc123', threadId: 'thr_1' }] });
      }
      if (url.includes('/messages/msg_abc123')) {
        return makeJsonResponse({
          id: 'msg_abc123',
          threadId: 'thr_1',
          labelIds: ['INBOX', 'UNREAD'],
          snippet: 'Hello from Gmail direct browser fetch',
          internalDate: String(Date.now()),
          payload: {
            headers: [
              { name: 'From', value: 'Alice <alice@example.com>' },
              { name: 'Subject', value: 'Test Direct Load' },
              { name: 'Date', value: new Date().toUTCString() },
            ],
          },
        });
      }
      return makeJsonResponse({}, 404);
    };

    const store = createGmailStoreInstance({
      fetchImpl: mockFetch,
      persistToSessionStorage: false,
      enableRetryTimers: false,
    });

    store.setBrowserToken('ya29.direct_inbox_token_1234567890', 'tusharattri003@gmail.com', Date.now() + 50 * 60_000);

    // 1. Loaded state
    const ok1 = await store.loadInbox({ filter: 'all' });
    assert.equal(ok1, true);
    assert.equal(store.getState().inboxState, 'loaded');
    assert.equal(store.getState().messages.length, 1);
    assert.equal(store.getState().messages[0].subject, 'Test Direct Load');
    assert.equal(calledUrls.some((u) => u.includes('/api/v1/connect/gmail/status')), false);

    // 2. Empty state (HTTP 200 with 0 messages)
    mode = 'empty';
    const ok2 = await store.loadInbox({ filter: 'all' });
    assert.equal(ok2, true);
    assert.equal(store.getState().inboxState, 'empty');
    assert.equal(store.getState().messages.length, 0);
    assert.equal(store.getState().inboxError, null);

    // 3. Error state (HTTP 429 -> NEVER shown as empty!)
    mode = 'error';
    const ok3 = await store.loadInbox({ filter: 'all' });
    assert.equal(ok3, false);
    assert.equal(store.getState().inboxState, 'error');
    assert.equal(store.getState().inboxError?.httpStatus, 429);
    assert.equal(store.getState().snapshot.state, 'connected');
  });

  it('rejects Firebase ID token JWTs in setBrowserToken and handles expired tokens cleanly without silent disconnected drop', async () => {
    let now = 1_700_000_000_000;
    const store = createGmailStoreInstance({
      fetchImpl: async () =>
        makeJsonResponse({
          success: true,
          data: { status: 'disconnected', connected: false, tokenSource: 'none' },
        }),
      persistToSessionStorage: false,
      enableRetryTimers: false,
      now: () => now,
    });

    // Reject 3-part JWT
    store.setBrowserToken('eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl', 'user@gmail.com', now + 3600_000);
    assert.equal(store.getState().accessToken, null);

    // Accept real Google access token, then advance time past expiry -> transitions cleanly to token_expired
    store.setBrowserToken('ya29.real_access_token_1234567890', 'user@gmail.com', now + 60_000);
    assert.equal(store.getState().accessToken, 'ya29.real_access_token_1234567890');
    now += 120_000;

    await store.checkStatus();
    assert.equal(store.getState().snapshot.state, 'token_expired');
    assert.equal(store.getState().snapshot.googleReason, 'token_expired');
    assert.equal(store.getState().accessToken, null);
  });

  it('tries 1 silent refresh on 401 and sets token_expired (not disconnected) when refresh also fails', async () => {
    const urlsCalled: string[] = [];

    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      urlsCalled.push(url);
      if (url.includes('refresh=1')) {
        return makeJsonResponse({
          success: true,
          data: {
            status: 'disconnected',
            statusLabel: 'Ready to Connect',
            connected: false,
            tokenSource: 'none',
            oauthServerConfigured: true,
            missingSecrets: [],
            redirectUri: '',
            scope: '',
            email: null,
            message: 'No server refresh token.',
          },
        });
      }
      return makeJsonResponse({
        success: true,
        data: {
          status: 'token_expired',
          statusLabel: 'Token Expired',
          connected: false,
          tokenSource: 'browser_session',
          oauthServerConfigured: true,
          missingSecrets: [],
          redirectUri: '',
          scope: '',
          email: 'user@gmail.com',
          httpStatus: 401,
          googleReason: 'invalid_token',
          message: 'Token expired.',
        },
      });
    };

    const store = createGmailStoreInstance({
      fetchImpl: mockFetch,
      getAegisJwt: () => 'jwt_test_token',
      persistToSessionStorage: false,
      enableRetryTimers: false,
    });

    store.setBrowserToken('ya29.expired_token_1234567890', 'user@gmail.com', Date.now() + 50 * 60_000);
    await store.checkStatus();

    // Must have attempted exactly 1 silent refresh (?refresh=1)
    assert.equal(urlsCalled.filter((u) => u.includes('refresh=1')).length, 1);
    // Must end in token_expired (NOT disconnected) and clear the dead token
    assert.equal(store.getState().snapshot.state, 'token_expired');
    assert.equal(store.getState().accessToken, null);
  });

  it('clears token cleanly on explicit disconnect and sign out', async () => {
    const store = createGmailStoreInstance({
      fetchImpl: async () => makeJsonResponse({ success: true, message: 'Disconnected.' }),
      getAegisJwt: () => 'jwt_test_token',
      persistToSessionStorage: false,
      enableRetryTimers: false,
    });

    store.setBrowserToken('ya29.active_token_1234567890', 'user@gmail.com', Date.now() + 50 * 60_000);
    assert.equal(store.getState().accessToken, 'ya29.active_token_1234567890');

    await store.disconnect();
    assert.equal(store.getState().accessToken, null);
    assert.equal(store.getState().snapshot.state, 'disconnected');

    store.setBrowserToken('ya29.active_token_9876543210', 'user@gmail.com', Date.now() + 50 * 60_000);
    store.clearOnSignOut();
    assert.equal(store.getState().accessToken, null);
    assert.equal(store.getState().snapshot.state, 'disconnected');
  });
});
