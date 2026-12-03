import test from 'node:test';
import assert from 'node:assert/strict';
import {
  validateFullName,
  evaluateAgePrivacy,
  validateEncryptionPassphrase,
  generateCryptographicPassphrase,
  buildRecoverySheetText,
} from '../signupValidation.js';
import { classifyGmailApiError } from '../../integrations/gmailOAuthService.js';
import {
  detectSensitiveContentForAi,
  buildOfflineAssistantFallback,
} from '../../assistant/assistantService.js';
import { sanitizeDiagnosticText } from '../../diagnostics/safeDebugStore.js';

test('validateFullName trims and validates allowed name characters', () => {
  const ok = validateFullName("  Mary-Jane O'Connor  ");
  assert.equal(ok.valid, true);
  assert.equal(ok.trimmed, "Mary-Jane O'Connor");

  assert.equal(validateFullName('A').valid, false);
  assert.equal(validateFullName('John123').valid, false);
  assert.equal(validateFullName('A'.repeat(61)).valid, false);
});

test('evaluateAgePrivacy blocks under-13, notes parental consent for 13-17, and stores only range buckets', () => {
  const under13 = evaluateAgePrivacy(12);
  assert.equal(under13.valid, false);
  assert.equal(under13.blockedUnder13, true);
  assert.match(under13.error || '', /13/);

  const teen = evaluateAgePrivacy('15');
  assert.equal(teen.valid, true);
  assert.equal(teen.blockedUnder13, false);
  assert.equal(teen.isMinor, true);
  assert.equal(teen.ageRange, '13_17');
  assert.ok(teen.parentalConsentNote && teen.parentalConsentNote.includes('parent'));

  const adult = evaluateAgePrivacy(27);
  assert.equal(adult.valid, true);
  assert.equal(adult.isMinor, false);
  assert.equal(adult.ageRange, '25_34');
  assert.equal(adult.parentalConsentNote, null);
});

test('validateEncryptionPassphrase enforces distinct strong passphrase or 5-word phrase', () => {
  assert.equal(validateEncryptionPassphrase('short123').valid, false);
  assert.equal(validateEncryptionPassphrase('password12345').valid, false);

  const sameAsLogin = validateEncryptionPassphrase('StrongPass#2026!', 'StrongPass#2026!');
  assert.equal(sameAsLogin.valid, false);
  assert.ok(sameAsLogin.feedback.some((f) => f.includes('different')));

  const strongChars = validateEncryptionPassphrase('VaultKey#9876!Alpha', 'LoginPass#2026!');
  assert.equal(strongChars.valid, true);

  const generated = generateCryptographicPassphrase(5);
  assert.equal(generated.split('-').length, 5);
  assert.equal(validateEncryptionPassphrase(generated, 'LoginPass#2026!').valid, true);

  const sheet = buildRecoverySheetText({
    email: 'user@example.com',
    fullName: 'Test User',
    passphrase: generated,
  });
  assert.ok(sheet.includes(generated));
  assert.ok(sheet.includes('600,000'));
});

test('classifyGmailApiError accurately identifies Google 403 and 401 causes', () => {
  const apiOff = classifyGmailApiError(403, {
    error: {
      code: 403,
      status: 'PERMISSION_DENIED',
      message: 'Gmail API has not been used in project 123 before or it is disabled.',
      errors: [{ reason: 'accessNotConfigured' }],
    },
  });
  assert.equal(apiOff.diagnosis, 'api_not_enabled');
  assert.equal(apiOff.googleReason, 'accessNotConfigured');

  const noScope = classifyGmailApiError(403, {
    error: {
      code: 403,
      status: 'PERMISSION_DENIED',
      message: 'Request had insufficient authentication scopes.',
      errors: [{ reason: 'insufficientPermissions' }],
    },
  });
  assert.equal(noScope.diagnosis, 'scope_missing');

  const notTestUser = classifyGmailApiError(403, {
    error: {
      code: 403,
      message: 'Access blocked: access_denied for test user.',
      errors: [{ reason: 'access_denied' }],
    },
  });
  assert.equal(notTestUser.diagnosis, 'not_test_user');

  const rateLimited = classifyGmailApiError(403, {
    error: {
      code: 403,
      errors: [{ reason: 'rateLimitExceeded' }],
    },
  });
  assert.equal(rateLimited.diagnosis, 'rate_limited');

  const expired = classifyGmailApiError(401, {
    error: { code: 401, message: 'Invalid Credentials' },
  });
  assert.equal(expired.diagnosis, 'token_expired');
});

test('detectSensitiveContentForAi blocks keys, passphrases, and OTP codes', () => {
  assert.ok(detectSensitiveContentForAi('My key is AIzaSyD1234567890abcdefghijkLMNOPQRSTUV'));
  assert.ok(detectSensitiveContentForAi('-----BEGIN PRIVATE KEY----- abc'));
  assert.ok(detectSensitiveContentForAi('Here is my encryption passphrase: cedar-lantern-quartz'));
  assert.ok(detectSensitiveContentForAi('Your verification code is 492817'));
  assert.equal(
    detectSensitiveContentForAi('How does AegisNotify calculate CRITICAL alert priorities?'),
    null
  );
});

test('buildOfflineAssistantFallback returns helpful guidance without crashing', () => {
  const reply = buildOfflineAssistantFallback('How do I fix Gmail 403 error?');
  assert.ok(reply.length > 40);
  assert.match(reply, /Gmail/i);
});

test('sanitizeDiagnosticText redacts bearer tokens, JWTs, and Google API keys', () => {
  const sample =
    'Failed with Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc123.def456 and key AIzaSyD1234567890abcdefghijkLMNOPQRSTUV';
  const cleaned = sanitizeDiagnosticText(sample);
  assert.equal(cleaned.includes('eyJhbGci'), false);
  assert.equal(cleaned.includes('AIzaSyD'), false);
  assert.ok(cleaned.includes('[REDACTED_JWT]'));
  assert.ok(cleaned.includes('[REDACTED_API_KEY]'));
});
