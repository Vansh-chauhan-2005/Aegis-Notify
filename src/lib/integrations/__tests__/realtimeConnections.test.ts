import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { resolveConfinedWhatsappSessionDir } from '../whatsappPathSafety.js';
import {
  normalizePhoneForPairingCode,
  normalizeBaileysMessage,
  normalizeGmailMessage,
  filterNewGmailMessagesForSync,
  getAppConnectionMode,
} from '../realtimeHelpers.js';
import { APP_CATALOG } from '../../../data/appCatalog.js';

test('resolveConfinedWhatsappSessionDir isolates user sessions and blocks path traversal', () => {
  const base = path.resolve('/tmp/aegis-wa-test');
  const safe = resolveConfinedWhatsappSessionDir(base, 'user_123-abc');
  assert.ok(safe.startsWith(base + path.sep));
  assert.equal(path.basename(safe), 'user_123-abc');

  // Traversal sequences are sanitized inside baseDir, never escaping
  const sanitized = resolveConfinedWhatsappSessionDir(base, '../../etc/passwd');
  assert.ok(sanitized.startsWith(base + path.sep));
  assert.ok(!sanitized.includes('..'));

  assert.throws(() => resolveConfinedWhatsappSessionDir(base, ''));
});

test('normalizePhoneForPairingCode validates E.164 digit lengths', () => {
  assert.deepEqual(normalizePhoneForPairingCode('+91 98765-43210'), {
    valid: true,
    digits: '919876543210',
  });
  assert.equal(normalizePhoneForPairingCode('12345').valid, false);
  assert.equal(normalizePhoneForPairingCode('123456789012345678').valid, false);
});

test('normalizeBaileysMessage extracts text, sender, and urgency while ignoring own/status messages', () => {
  assert.equal(
    normalizeBaileysMessage({ key: { fromMe: true, remoteJid: '919876543210@s.whatsapp.net' } }),
    null
  );
  assert.equal(
    normalizeBaileysMessage({ key: { fromMe: false, remoteJid: 'status@broadcast' } }),
    null
  );

  const normalized = normalizeBaileysMessage({
    key: { id: 'msg_001', fromMe: false, remoteJid: '919876543210@s.whatsapp.net' },
    pushName: 'Rohan Sharma',
    messageTimestamp: 1730000000,
    message: {
      conversation: 'Urgent: Your OTP verification code is 492811',
    },
  });

  assert.ok(normalized);
  assert.equal(normalized.senderName, 'Rohan Sharma');
  assert.equal(normalized.senderPhone, '919876543210');
  assert.equal(normalized.priority, 'CRITICAL');
  assert.equal(normalized.isGroup, false);
});

test('normalizeGmailMessage parses headers/labels and filterNewGmailMessagesForSync prevents duplicates', () => {
  const raw1 = {
    id: 'gm_101',
    threadId: 'th_1',
    snippet: 'Your invoice payment is due tomorrow',
    internalDate: '1730000000000',
    labelIds: ['INBOX', 'UNREAD', 'IMPORTANT'],
    payload: {
      headers: [
        { name: 'From', value: 'Billing <billing@acme.com>' },
        { name: 'Subject', value: 'Invoice Action Required' },
        { name: 'Date', value: 'Thu, 26 Nov 2026 09:00:00 +0000' },
      ],
    },
  };
  const raw2 = {
    id: 'gm_102',
    threadId: 'th_2',
    snippet: 'Weekly newsletter discount sale',
    internalDate: '1730000001000',
    labelIds: ['INBOX'],
    payload: {
      headers: [
        { name: 'From', value: 'Deals <news@shop.com>' },
        { name: 'Subject', value: '50% off sale newsletter' },
      ],
    },
  };

  const m1 = normalizeGmailMessage(raw1);
  const m2 = normalizeGmailMessage(raw2);

  assert.equal(m1.subject, 'Invoice Action Required');
  assert.equal(m1.isUnread, true);
  assert.equal(m1.isImportant, true);
  assert.equal(m1.priority, 'HIGH');
  assert.equal(m2.isUnread, false);
  assert.equal(m2.priority, 'LOW');

  const synced = new Set<string>(['gm_old']);
  const firstBatch = filterNewGmailMessagesForSync([m1, m2], synced, { onlyUnread: true });
  assert.equal(firstBatch.length, 1);
  assert.equal(firstBatch[0].id, 'gm_101');

  synced.add('gm_101');
  const secondBatch = filterNewGmailMessagesForSync([m1, m2], synced, { onlyUnread: true });
  assert.equal(secondBatch.length, 0);
});

test('every app in APP_CATALOG maps to an active real-time connection mode', () => {
  assert.ok(APP_CATALOG.length >= 25);
  const wa = APP_CATALOG.find((a) => a.id === 'whatsapp');
  const gm = APP_CATALOG.find((a) => a.id === 'gmail');
  assert.ok(wa);
  assert.ok(gm);
  assert.equal(getAppConnectionMode(wa).mode, 'whatsapp_direct');
  assert.equal(getAppConnectionMode(gm).mode, 'gmail_oauth');

  for (const app of APP_CATALOG) {
    const mode = getAppConnectionMode(app);
    assert.ok(mode.primaryCta.length > 0);
    assert.ok(mode.badgeLabel.length > 0);
  }
});
