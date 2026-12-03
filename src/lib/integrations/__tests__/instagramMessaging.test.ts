/**
 * Comprehensive unit test suite for READ-ONLY Instagram messaging & unknown-sender threat detection.
 * Covers:
 * 1. HMAC-SHA256 webhook signature validation
 * 2. Meta GET verification challenge handshake
 * 3. Webhook event parsing (text, metadata-only attachments, echo ignore, story reply, reaction) & dedupe
 * 4. Recipient-to-uid mapping & unmapped recipient safety
 * 5. Retention expiry cleanup (1/7/30 days) & delete-all
 * 6. Hardened owner-only Firestore rules verification
 * 7. Sender trust classifier (trusted, known, unknown, muted)
 * 8. Instagram threat scorer (all 5 samples a–e, sextortion guidance, harmless false-positive checks, AI redaction)
 * 9. Muting behavior (no alert emitted, message still stored, High-risk still quietly scored)
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

import {
  verifyInstagramWebhookSignature,
  verifyInstagramWebhookChallenge,
  parseInstagramWebhookPayload,
} from '../instagramGraphClient.js';
import {
  classifyInstagramSenderTrust,
  analyzeInstagramMessageThreat,
  redactInstagramMessageForAi,
  buildSafeInstagramAlertPreview,
} from '../instagramThreatAnalyzer.js';
import {
  resetInstagramStoreForTests,
  saveInstagramAccountState,
  mapInstagramRecipientToUid,
  ingestInstagramMessageForUser,
  processVerifiedInstagramWebhookEvents,
  listInstagramMessagesForThread,
  listInstagramThreadsForUser,
  setInstagramSenderTrustLevel,
  updateInstagramUserSettings,
  cleanupExpiredInstagramMessages,
  deleteAllInstagramDataForUser,
  INSTAGRAM_TEST_SAMPLES,
} from '../instagramStore.js';

function signBody(body: string, secret: string): string {
  return `sha256=${crypto.createHmac('sha256', secret).update(body, 'utf8').digest('hex')}`;
}

test('1. HMAC-SHA256 signature validation accepts valid signatures and rejects tampered/missing/wrong ones', () => {
  const secret = 'test_app_secret_987654321';
  const rawBody = JSON.stringify({ object: 'instagram', entry: [{ id: '17841400001' }] });
  const validSig = signBody(rawBody, secret);

  assert.equal(verifyInstagramWebhookSignature(Buffer.from(rawBody, 'utf8'), validSig, secret), true);
  assert.equal(verifyInstagramWebhookSignature(rawBody, validSig, secret), true);

  // Tampered payload
  const tamperedBody = rawBody.replace('17841400001', '17841400002');
  assert.equal(verifyInstagramWebhookSignature(Buffer.from(tamperedBody, 'utf8'), validSig, secret), false);

  // Wrong secret
  assert.equal(verifyInstagramWebhookSignature(rawBody, validSig, 'wrong_secret'), false);

  // Missing or malformed signature header
  assert.equal(verifyInstagramWebhookSignature(rawBody, undefined, secret), false);
  assert.equal(verifyInstagramWebhookSignature(rawBody, '', secret), false);
  assert.equal(verifyInstagramWebhookSignature(rawBody, 'sha256=not-hex', secret), false);
  assert.equal(verifyInstagramWebhookSignature(rawBody, 'sha1=abcdef', secret), false);
});

test('2. Webhook GET verification handshake validates hub.mode and timing-safe verify_token', () => {
  const ok = verifyInstagramWebhookChallenge(
    { mode: 'subscribe', verifyToken: 'my_verify_secret', challenge: '1158201444' },
    'my_verify_secret'
  );
  assert.equal(ok.ok, true);
  assert.equal(ok.status, 200);
  assert.equal(ok.body, '1158201444');

  const wrongToken = verifyInstagramWebhookChallenge(
    { mode: 'subscribe', verifyToken: 'bad_token', challenge: '1158201444' },
    'my_verify_secret'
  );
  assert.equal(wrongToken.ok, false);
  assert.equal(wrongToken.status, 403);

  const wrongMode = verifyInstagramWebhookChallenge(
    { mode: 'unsubscribe', verifyToken: 'my_verify_secret', challenge: '1158201444' },
    'my_verify_secret'
  );
  assert.equal(wrongMode.ok, false);
  assert.equal(wrongMode.status, 403);

  const missingConfig = verifyInstagramWebhookChallenge(
    { mode: 'subscribe', verifyToken: 'any', challenge: '123' },
    ''
  );
  assert.equal(missingConfig.ok, false);
  assert.equal(missingConfig.status, 503);
});

test('3. Event parsing extracts messages, metadata-only attachments, story replies, reactions, and ignores is_echo', () => {
  const payload = {
    object: 'instagram',
    entry: [
      {
        id: 'ig_biz_001',
        time: 1730000000000,
        messaging: [
          {
            sender: { id: 'ig_sender_1' },
            recipient: { id: 'ig_biz_001' },
            timestamp: 1730000001000,
            message: {
              mid: 'm_1001.abc',
              text: 'Hello there!',
              reply_to: { story: { url: 'https://cdn.example.invalid/story.jpg', id: 'story_1' } },
              attachments: [
                {
                  type: 'file',
                  payload: { url: 'https://files.example.invalid/invoice.pdf.exe' },
                },
              ],
            },
          },
          {
            sender: { id: 'ig_biz_001' },
            recipient: { id: 'ig_sender_1' },
            timestamp: 1730000002000,
            message: {
              mid: 'm_echo_999',
              text: 'Echo of my own outbound message',
              is_echo: true,
            },
          },
          {
            sender: { id: 'ig_sender_1' },
            recipient: { id: 'ig_biz_001' },
            timestamp: 1730000003000,
            reaction: {
              mid: 'm_1001.abc',
              action: 'react',
              emoji: '👍',
            },
          },
        ],
      },
    ],
  };

  const parsed = parseInstagramWebhookPayload(payload);
  assert.equal(parsed.ignoredEchoCount, 1);
  assert.equal(parsed.events.length, 2);
  assert.equal(parsed.events[0].mid, 'm_1001.abc');
  assert.equal(parsed.events[0].isStoryReply, true);
  assert.equal(parsed.events[0].attachments.length, 1);
  assert.equal(parsed.events[0].attachments[0].type, 'file');
  assert.equal(parsed.events[0].attachments[0].name, 'invoice.pdf.exe');
  assert.equal(parsed.events[0].attachments[0].urlHost, 'files.example.invalid');
  // Ensure raw attachment URL is NOT stored directly
  assert.equal('url' in (parsed.events[0].attachments[0] as any), false);
  assert.equal(parsed.events[1].isReaction, true);
  assert.equal(parsed.events[1].reactionEmoji, '👍');
});

test('4. uid mapping & deduplication by mid work reliably and ignore unmapped recipients', async () => {
  resetInstagramStoreForTests();
  saveInstagramAccountState({
    uid: 'user_abc_123',
    state: 'connected',
    stateMessage: 'Connected',
    igUserId: 'ig_acct_555',
    username: 'my_creator_acct',
    grantedScopes: ['instagram_business_basic', 'instagram_business_manage_messages'],
    webhookSubscribed: true,
    updatedAt: new Date().toISOString(),
  });

  assert.equal(mapInstagramRecipientToUid('ig_acct_555'), 'user_abc_123');
  assert.equal(mapInstagramRecipientToUid('ig_unknown_recipient'), null);

  const events = [
    {
      recipientId: 'ig_acct_555',
      senderId: 'sender_42',
      mid: 'mid_unique_1',
      timestampMs: Date.now(),
      text: 'Hi! Checking in.',
      attachments: [],
      isStoryReply: false,
      isReaction: false,
    },
    {
      recipientId: 'ig_acct_555',
      senderId: 'sender_42',
      mid: 'mid_unique_1', // duplicate mid
      timestampMs: Date.now(),
      text: 'Hi! Checking in.',
      attachments: [],
      isStoryReply: false,
      isReaction: false,
    },
    {
      recipientId: 'ig_other_unmapped',
      senderId: 'sender_99',
      mid: 'mid_unmapped_1',
      timestampMs: Date.now(),
      text: 'Should not be stored',
      attachments: [],
      isStoryReply: false,
      isReaction: false,
    },
  ];

  const stats = await processVerifiedInstagramWebhookEvents(events);
  assert.equal(stats.processed, 1);
  assert.equal(stats.duplicates, 1);
  assert.equal(stats.unmappedRecipients, 1);

  const decrypted = listInstagramMessagesForThread('user_abc_123', 'sender_42');
  assert.equal(decrypted.length, 1);
  assert.equal(decrypted[0].text, 'Hi! Checking in.');
});

test('5. Retention cleanup deletes expired messages & prunes empty threads; delete-all wipes everything', async () => {
  resetInstagramStoreForTests();
  const uid = 'user_retention_1';
  updateInstagramUserSettings(uid, { retentionDays: 1 });

  await ingestInstagramMessageForUser(
    uid,
    {
      recipientId: 'ig_1',
      senderId: 'sender_old',
      mid: 'mid_old_1',
      timestampMs: Date.now() - 3 * 24 * 60 * 60 * 1000,
      text: 'Expiring message',
      attachments: [],
      isStoryReply: false,
      isReaction: false,
    },
    { isTest: true, skipRemoteProfileLookup: true, skipSafeBrowsingLookup: true, persistToDisk: false }
  );

  // Simulate clock moving forward 2 days so 1-day retention expires
  const futureMs = Date.now() + 2 * 24 * 60 * 60 * 1000;
  const cleanup = await cleanupExpiredInstagramMessages(uid, futureMs, false);
  assert.equal(cleanup.deletedMessages, 1);
  assert.equal(cleanup.deletedThreads, 1);
  assert.equal(listInstagramThreadsForUser(uid).length, 0);

  // Add another message and verify Delete All
  await ingestInstagramMessageForUser(
    uid,
    {
      recipientId: 'ig_1',
      senderId: 'sender_new',
      mid: 'mid_new_1',
      timestampMs: Date.now(),
      text: 'Fresh message',
      attachments: [],
      isStoryReply: false,
      isReaction: false,
    },
    { isTest: true, skipRemoteProfileLookup: true, skipSafeBrowsingLookup: true, persistToDisk: false }
  );
  assert.equal(listInstagramThreadsForUser(uid).length, 1);

  const wiped = await deleteAllInstagramDataForUser(uid, false);
  assert.equal(wiped.deletedMessages, 1);
  assert.equal(wiped.deletedThreads, 1);
  assert.equal(wiped.deletedSenders, 2);
  assert.equal(listInstagramThreadsForUser(uid).length, 0);
});

test('6. Firestore security rules enforce strict owner-only access and server-only creation for Instagram collections', () => {
  const rulesPath = path.join(process.cwd(), 'firestore.rules');
  const rules = fs.readFileSync(rulesPath, 'utf8');

  // Must NEVER contain permissive allow read, write: if true
  assert.equal(/allow\s+read,\s*write\s*:\s*if\s+true\b/.test(rules), false);

  // Verify all 3 Instagram subcollections exist with strict rules
  assert.match(rules, /match \/instagramMessages\/\{mid\}/);
  assert.match(rules, /match \/instagramThreads\/\{senderId\}/);
  assert.match(rules, /match \/instagramSenders\/\{senderId\}/);

  // Extract each match block and check exact permissions
  const msgBlock = rules.slice(
    rules.indexOf('match /instagramMessages/{mid}'),
    rules.indexOf('match /instagramThreads/{senderId}')
  );
  assert.match(msgBlock, /allow create:\s*if false;/);
  assert.match(msgBlock, /allow update:\s*if false;/);
  assert.match(msgBlock, /isOwner\(userId\)/);

  const threadBlock = rules.slice(
    rules.indexOf('match /instagramThreads/{senderId}'),
    rules.indexOf('match /instagramSenders/{senderId}')
  );
  assert.match(threadBlock, /allow create:\s*if false;/);
  assert.match(threadBlock, /affectedKeys\(\)\.hasOnly\(\['unreadCount', 'read', 'updatedAt'\]\)/);

  const senderBlock = rules.slice(
    rules.indexOf('match /instagramSenders/{senderId}'),
    rules.indexOf('match /ephemeralMessages/{messageId}')
  );
  assert.match(senderBlock, /allow create:\s*if false;/);
  assert.match(senderBlock, /affectedKeys\(\)\.hasOnly\(\['trustLevel', 'updatedAt'\]\)/);
  assert.match(senderBlock, /incoming\(\)\.trustLevel in \['trusted', 'muted', 'unknown'\]/);
});

test('7. Sender trust classifier handles Trusted, Known, Unknown, and Muted accurately', () => {
  assert.equal(
    classifyInstagramSenderTrust({ storedTrust: 'trusted', priorMessageCount: 0 }),
    'trusted'
  );
  assert.equal(
    classifyInstagramSenderTrust({ storedTrust: 'muted', priorMessageCount: 10 }),
    'muted'
  );
  assert.equal(
    classifyInstagramSenderTrust({ storedTrust: 'unknown', priorMessageCount: 5, isBusinessFollowUser: true }),
    'unknown'
  );
  assert.equal(
    classifyInstagramSenderTrust({ storedTrust: null, priorMessageCount: 0, isBusinessFollowUser: true }),
    'known'
  );
  assert.equal(
    classifyInstagramSenderTrust({ storedTrust: null, priorMessageCount: 2, isBusinessFollowUser: false }),
    'known'
  );
  assert.equal(
    classifyInstagramSenderTrust({ storedTrust: null, priorMessageCount: 0, isBusinessFollowUser: false }),
    'unknown'
  );
});

test('8. Instagram threat scorer correctly scores all 5 test samples (a–e), harmless DMs, and AI redaction', () => {
  // Sample A: Normal message from known/followed sender -> NO_WARNING_SIGNS (never says "safe")
  const sampleA = INSTAGRAM_TEST_SAMPLES.a;
  const resA = analyzeInstagramMessageThreat({
    text: sampleA.text,
    sender: { senderId: sampleA.senderId, ...sampleA.overrideProfile, priorMessageCount: 5 },
  });
  assert.equal(resA.trustLevel, 'known');
  assert.equal(resA.riskLevel, 'NO_WARNING_SIGNS');
  assert.equal(resA.riskLabel, 'No warning signs found');
  assert.equal(resA.disclaimer, 'Heuristic check, not an antivirus.');

  // Sample B: First-time unknown sender + shortened link -> unknown, >= MEDIUM
  const sampleB = INSTAGRAM_TEST_SAMPLES.b;
  const resB = analyzeInstagramMessageThreat({
    text: sampleB.text,
    sender: { senderId: sampleB.senderId, ...sampleB.overrideProfile, priorMessageCount: 0 },
  });
  assert.equal(resB.trustLevel, 'unknown');
  assert.ok(resB.riskLevel === 'MEDIUM' || resB.riskLevel === 'HIGH');
  assert.ok(resB.reasons.length >= 2);

  // Sample C: Fake Instagram Support copyright/account-deletion notice -> unknown, HIGH
  const sampleC = INSTAGRAM_TEST_SAMPLES.c;
  const resC = analyzeInstagramMessageThreat({
    text: sampleC.text,
    sender: { senderId: sampleC.senderId, ...sampleC.overrideProfile, priorMessageCount: 0 },
  });
  assert.equal(resC.trustLevel, 'unknown');
  assert.equal(resC.riskLevel, 'HIGH');
  assert.ok(resC.riskScore >= 75);

  // Sample D: Unknown sender asking for 6-digit OTP -> unknown, HIGH
  const sampleD = INSTAGRAM_TEST_SAMPLES.d;
  const resD = analyzeInstagramMessageThreat({
    text: sampleD.text,
    sender: { senderId: sampleD.senderId, ...sampleD.overrideProfile, priorMessageCount: 0 },
  });
  assert.equal(resD.trustLevel, 'unknown');
  assert.equal(resD.riskLevel, 'HIGH');

  // Sample E: Sextortion/blackmail threat -> unknown, HIGH, sensitive flag, redacted preview, supportive steps
  const sampleE = INSTAGRAM_TEST_SAMPLES.e;
  const resE = analyzeInstagramMessageThreat({
    text: sampleE.text,
    sender: { senderId: sampleE.senderId, ...sampleE.overrideProfile, priorMessageCount: 0 },
  });
  assert.equal(resE.trustLevel, 'unknown');
  assert.equal(resE.riskLevel, 'HIGH');
  assert.equal(resE.isSensitiveSextortion, true);
  assert.ok(resE.recommendedActions.some((a) => a.toLowerCase().includes('do not pay')));
  assert.ok(resE.recommendedActions.some((a) => a.includes('StopNCII.org')));

  const safePreviewE = buildSafeInstagramAlertPreview(sampleE.text, resE.isSensitiveSextortion);
  assert.equal(safePreviewE.includes('$500'), false);
  assert.equal(safePreviewE.includes('private photos'), false);

  // False-positive check: harmless message from unknown sender without links/scam cues stays NO_WARNING_SIGNS in normal mode
  const harmless = analyzeInstagramMessageThreat({
    text: 'Hi, love your photography page! Where was that sunset photo taken?',
    sender: {
      senderId: 'ig_fan_1',
      username: 'sarah_travels',
      displayName: 'Sarah',
      priorMessageCount: 0,
    },
    sensitivity: 'normal',
  });
  assert.equal(harmless.trustLevel, 'unknown');
  assert.equal(harmless.riskLevel, 'NO_WARNING_SIGNS');

  // AI redaction strips OTP codes, passwords, and phone numbers
  const redacted = redactInstagramMessageForAi(
    'My OTP code is 482910, password: MySecret99, call me at +1 415-555-0192'
  );
  assert.equal(redacted.includes('482910'), false);
  assert.equal(redacted.includes('MySecret99'), false);
  assert.equal(redacted.includes('415-555-0192'), false);
});

test('9. Muting suppresses alerts while still storing messages and quietly flagging High-risk threats', async () => {
  resetInstagramStoreForTests();
  const uid = 'user_mute_test';

  // Seed sender
  await ingestInstagramMessageForUser(
    uid,
    {
      recipientId: 'ig_1',
      senderId: 'sender_spammer',
      mid: 'mid_mute_1',
      timestampMs: Date.now(),
      text: 'Hello there',
      attachments: [],
      isStoryReply: false,
      isReaction: false,
    },
    { isTest: true, skipRemoteProfileLookup: true, skipSafeBrowsingLookup: true, persistToDisk: false }
  );

  // Mute sender inside AegisNotify
  setInstagramSenderTrustLevel(uid, 'sender_spammer', 'muted');

  // Send a HIGH-risk message from muted sender
  const highMuted = await ingestInstagramMessageForUser(
    uid,
    {
      recipientId: 'ig_1',
      senderId: 'sender_spammer',
      mid: 'mid_mute_2',
      timestampMs: Date.now() + 1000,
      text: 'Instagram Support Notice: Your account will be permanently disabled within 24 hours. Verify at https://instagrarn-help.invalid/login',
      attachments: [],
      isStoryReply: false,
      isReaction: false,
    },
    { isTest: true, skipRemoteProfileLookup: true, skipSafeBrowsingLookup: true, persistToDisk: false }
  );

  assert.equal(highMuted.stored, true);
  assert.equal(highMuted.trustLevel, 'muted');
  assert.equal(highMuted.alertEmitted, false); // No toast/desktop/Live Alert ping for muted sender!
  assert.equal(highMuted.riskLevel, 'HIGH'); // Still quietly scored HIGH in Inbox!

  const msgs = listInstagramMessagesForThread(uid, 'sender_spammer');
  assert.equal(msgs.length, 2);
  assert.equal(msgs[1].riskLevel, 'HIGH');
});
