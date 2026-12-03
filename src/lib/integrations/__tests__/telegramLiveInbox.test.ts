import test from 'node:test';
import assert from 'node:assert/strict';
import {
  maskTelegramToken,
  redactTelegramToken,
  validateBotTokenFormat,
  callTelegramGetMe,
  callTelegramDeleteWebhook,
  callTelegramGetUpdates,
  type TelegramFetchFn,
} from '../telegramBotClient';
import {
  parseTelegramUpdate,
  evaluateTelegramMessageThroughAegisPipeline,
  buildSampleTelegramMessage,
} from '../telegramAlertAdapter';
import { TelegramLiveStore } from '../telegramLiveStore';
import { InMemoryDedupWindow } from '../../dedup/pipeline';

const SAMPLE_VALID_TOKEN = '123456789:AAHfakeTokenValueForUnitTests9876';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

test('maskTelegramToken shows only the last 4 characters and redactTelegramToken strips raw tokens', () => {
  assert.equal(maskTelegramToken(SAMPLE_VALID_TOKEN), '••••••••9876');
  assert.equal(maskTelegramToken(''), '');

  const rawLog = `Failed calling https://api.telegram.org/bot${SAMPLE_VALID_TOKEN}/getUpdates`;
  const safe = redactTelegramToken(rawLog, SAMPLE_VALID_TOKEN);
  assert.equal(safe.includes(SAMPLE_VALID_TOKEN), false);
  assert.equal(safe.includes('9876'), false);
});

test('validateBotTokenFormat accepts BotFather-style tokens and rejects empty or malformed input', () => {
  assert.equal(validateBotTokenFormat('').ok, false);
  assert.equal(validateBotTokenFormat('not-a-valid-token').ok, false);
  assert.equal(validateBotTokenFormat(SAMPLE_VALID_TOKEN).ok, true);
});

test('parseTelegramUpdate handles text, photo captions, photo/document without captions, and channel_post', () => {
  const textMsg = parseTelegramUpdate({
    update_id: 101,
    message: {
      message_id: 1,
      date: 1700000000,
      from: { id: 42, first_name: 'Jane', last_name: 'Doe', username: 'janedoe' },
      chat: { id: 42, type: 'private', first_name: 'Jane' },
      text: 'Server alert check',
    },
  });
  assert.ok(textMsg);
  assert.equal(textMsg.senderName, 'Jane Doe');
  assert.equal(textMsg.senderUsername, '@janedoe');
  assert.equal(textMsg.chatType, 'private');
  assert.equal(textMsg.text, 'Server alert check');

  const photoNoCaption = parseTelegramUpdate({
    update_id: 102,
    message: {
      message_id: 2,
      date: 1700000010,
      from: { id: 42, first_name: 'Jane' },
      chat: { id: -1001, type: 'supergroup', title: 'Ops Room' },
      photo: [{ file_id: 'abc' }],
    },
  });
  assert.ok(photoNoCaption);
  assert.equal(photoNoCaption.chatType, 'group');
  assert.equal(photoNoCaption.chatName, 'Ops Room');
  assert.equal(photoNoCaption.text, '[photo]');

  const docNoCaption = parseTelegramUpdate({
    update_id: 103,
    message: {
      message_id: 3,
      date: 1700000020,
      from: { id: 42, first_name: 'Jane' },
      chat: { id: 42, type: 'private', first_name: 'Jane' },
      document: { file_id: 'doc1', file_name: 'report.pdf' },
    },
  });
  assert.ok(docNoCaption);
  assert.equal(docNoCaption.text, '[document]');

  const channelPost = parseTelegramUpdate({
    update_id: 104,
    channel_post: {
      message_id: 4,
      date: 1700000030,
      chat: { id: -10099, type: 'channel', title: 'Status Announcements' },
      caption: 'Maintenance complete',
      photo: [{ file_id: 'img1' }],
    },
  });
  assert.ok(channelPost);
  assert.equal(channelPost.chatType, 'channel');
  assert.equal(channelPost.chatName, 'Status Announcements');
  assert.equal(channelPost.text, '[photo] Maintenance complete');
});

test('adapter feeds Telegram messages into existing priority scoring & dedup engines accurately', async () => {
  const dedupWindow = new InMemoryDedupWindow();

  const urgentSample = buildSampleTelegramMessage('urgent');
  const normalSample = buildSampleTelegramMessage('normal');

  const urgentResult = await evaluateTelegramMessageThroughAegisPipeline(urgentSample, {
    userId: 'unit_test_user',
    dedupWindow,
  });
  const normalResult = await evaluateTelegramMessageThroughAegisPipeline(normalSample, {
    userId: 'unit_test_user',
    dedupWindow,
  });

  assert.ok(
    urgentResult.priorityScore > normalResult.priorityScore,
    `Expected urgent score (${urgentResult.priorityScore}) > normal score (${normalResult.priorityScore})`
  );
  assert.equal(urgentResult.priorityLabel, 'HIGH');
  assert.equal(normalResult.priorityLabel, 'MEDIUM');
  assert.equal(urgentResult.isDuplicate, false);
  assert.equal(normalResult.isDuplicate, false);
  assert.equal(urgentResult.dashboardAlert.sourceAppId, 'telegram');
  assert.equal(urgentResult.dashboardAlert.sourceAppName, 'Telegram');

  // Duplicate of urgent sample should merge via existing dedup pipeline
  const dupUrgentSample = buildSampleTelegramMessage('duplicate', urgentResult);
  const dupUrgentResult = await evaluateTelegramMessageThroughAegisPipeline(dupUrgentSample, {
    userId: 'unit_test_user',
    dedupWindow,
  });
  assert.equal(dupUrgentResult.isDuplicate, true);
  assert.equal(dupUrgentResult.dedupAction, 'MERGE');

  // Duplicate of the normal sample should also be flagged by the EXISTING dedup pipeline
  const duplicateSample = buildSampleTelegramMessage('duplicate', normalResult);
  const dupResult = await evaluateTelegramMessageThroughAegisPipeline(duplicateSample, {
    userId: 'unit_test_user',
    dedupWindow,
  });
  assert.equal(dupResult.isDuplicate, true);
  assert.equal(dupResult.dedupAction, 'MERGE');
  assert.equal(dupResult.dashboardAlert.isDuplicate, true);
});

test('TelegramLiveStore calls getMe -> deleteWebhook -> getUpdates with timeout=25 and tracks offset without double-processing', async () => {
  const calledMethods: Array<{ method: string; body?: Record<string, unknown> }> = [];
  let pollCount = 0;

  const mockFetch: TelegramFetchFn = async (input, init) => {
    const url = String(input);
    const method = url.split('/').pop() || '';
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : undefined;
    calledMethods.push({ method, body });

    if (method === 'getMe') {
      return jsonResponse({
        ok: true,
        result: { id: 777, is_bot: true, first_name: 'AegisBot', username: 'aegis_live_bot' },
      });
    }
    if (method === 'deleteWebhook') {
      return jsonResponse({ ok: true, result: true });
    }
    if (method === 'getUpdates') {
      pollCount += 1;
      if (pollCount === 1) {
        return jsonResponse({
          ok: true,
          result: [
            {
              update_id: 500,
              message: {
                message_id: 10,
                date: Math.floor(Date.now() / 1000),
                from: { id: 88, first_name: 'Sam', username: 'sam_dev' },
                chat: { id: 88, type: 'private', first_name: 'Sam' },
                text: 'Production deploy finished cleanly',
              },
            },
          ],
        });
      }
      // Pause second poll until aborted
      return new Promise<Response>((_, reject) => {
        init?.signal?.addEventListener('abort', () => {
          reject(new DOMException('Aborted', 'AbortError'));
        });
      });
    }
    if (method === 'sendMessage') {
      return jsonResponse({
        ok: true,
        result: {
          message_id: 11,
          date: Math.floor(Date.now() / 1000),
          chat: { id: 88, type: 'private' },
          text: String(body?.text || ''),
        },
      });
    }
    return jsonResponse({ ok: false, error_code: 404, description: 'Not found' }, 404);
  };

  const dashboardFeed: unknown[] = [];
  const store = new TelegramLiveStore({
    fetchImpl: mockFetch,
    dedupWindow: new InMemoryDedupWindow(),
    pollTimeoutSec: 25,
  });
  store.setDashboardAlertHandler((alert) => dashboardFeed.push(alert));

  const connected = await store.connect(SAMPLE_VALID_TOKEN, false);
  assert.equal(connected, true);

  // Give the first poll cycle a brief tick to settle
  await new Promise((r) => setTimeout(r, 40));

  const snap = store.getSnapshot();
  assert.equal(snap.status, 'connected');
  assert.equal(snap.bot?.first_name, 'AegisBot');
  assert.equal(snap.bot?.username, 'aegis_live_bot');
  assert.equal(snap.maskedToken, '••••••••9876');
  assert.equal(snap.messages.length, 1);
  assert.equal(dashboardFeed.length, 1);

  // Verify call sequence: getMe -> deleteWebhook -> getUpdates(timeout=25) -> getUpdates(offset=501)
  assert.equal(calledMethods[0].method, 'getMe');
  assert.equal(calledMethods[1].method, 'deleteWebhook');
  assert.equal(calledMethods[2].method, 'getUpdates');
  assert.equal(calledMethods[2].body?.timeout, 25);
  assert.equal(calledMethods[3].method, 'getUpdates');
  assert.equal(calledMethods[3].body?.offset, 501);

  // Verify full token never leaked into activity log
  for (const entry of snap.activityLog) {
    assert.equal(entry.message.includes(SAMPLE_VALID_TOKEN), false);
  }

  // Send reply: rejected for unknown chat, accepted for chat 88 that messaged the bot
  const badReply = await store.sendReply('999999', 'Hello?');
  assert.equal(badReply, false);

  const goodReply = await store.sendReply('88', 'Got your alert!');
  assert.equal(goodReply, true);

  // Clear view empties Live Inbox ONLY without touching dashboardFeed
  store.clearView();
  assert.equal(store.getSnapshot().messages.length, 0);
  assert.equal(dashboardFeed.length, 1);

  // Disconnect stops polling and clears token/bot state
  store.disconnect();
  const afterDisconnect = store.getSnapshot();
  assert.equal(afterDisconnect.status, 'disconnected');
  assert.equal(afterDisconnect.isPolling, false);
  assert.equal(afterDisconnect.bot, null);
  assert.equal(afterDisconnect.maskedToken, '');
});

test('TelegramLiveStore surfaces clear error on invalid token (401) and never crashes', async () => {
  const mock401Fetch: TelegramFetchFn = async () =>
    jsonResponse({ ok: false, error_code: 401, description: 'Unauthorized' }, 401);

  const store = new TelegramLiveStore({
    fetchImpl: mock401Fetch,
    dedupWindow: new InMemoryDedupWindow(),
  });

  const ok = await store.connect(SAMPLE_VALID_TOKEN, false);
  assert.equal(ok, false);
  const snap = store.getSnapshot();
  assert.equal(snap.status, 'error');
  assert.ok(snap.errorMessage?.toLowerCase().includes('invalid bot token'));
  assert.equal(snap.isPolling, false);
});

test('callTelegramGetMe, callTelegramDeleteWebhook, and callTelegramGetUpdates propagate network failures cleanly', async () => {
  const failingFetch: TelegramFetchFn = async () => {
    throw new TypeError('Failed to fetch');
  };

  await assert.rejects(
    () => callTelegramGetMe(SAMPLE_VALID_TOKEN, { fetchImpl: failingFetch }),
    (err: unknown) => err instanceof Error && err.message.includes('Network error')
  );
  await assert.rejects(
    () => callTelegramDeleteWebhook(SAMPLE_VALID_TOKEN, { fetchImpl: failingFetch }),
    (err: unknown) => err instanceof Error && err.message.includes('Network error')
  );
  await assert.rejects(
    () => callTelegramGetUpdates(SAMPLE_VALID_TOKEN, { fetchImpl: failingFetch }),
    (err: unknown) => err instanceof Error && err.message.includes('Network error')
  );
});
