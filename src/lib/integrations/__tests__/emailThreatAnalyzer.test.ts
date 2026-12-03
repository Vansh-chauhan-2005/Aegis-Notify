import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeEmailRisk,
  extractLinksFromEmail,
  parseEmailAddress,
  redactEmailForAiAnalysis,
} from '../emailThreatAnalyzer.js';

describe('emailThreatAnalyzer — pure heuristic risk engine', () => {
  it('returns NO_WARNING_SIGNS (never "Safe") with honest disclaimer for a clean email', () => {
    const report = analyzeEmailRisk({
      from: 'Alex Rivera <alex@company-team.com>',
      replyTo: 'alex@company-team.com',
      returnPath: '<alex@company-team.com>',
      subject: 'Thursday project notes',
      snippet: 'Hi team, here are the notes from our standup today.',
      textBody: 'Hi team,\n\nHere are the notes from our standup today. See you tomorrow!\n',
      authenticationResults: 'mx.google.com; dkim=pass; spf=pass; dmarc=pass',
      isFullAnalysis: true,
    });

    assert.equal(report.riskLevel, 'NO_WARNING_SIGNS');
    assert.equal(report.riskLabel, 'No warning signs found');
    assert.equal(report.riskLabel.toLowerCase().includes('safe'), false);
    assert.equal(report.disclaimer, 'Heuristic check, not an antivirus.');
    assert.equal(report.authSummary.spf, 'pass');
    assert.equal(report.authSummary.dkim, 'pass');
    assert.equal(report.authSummary.dmarc, 'pass');
    assert.equal(report.reasons.length, 0);
  });

  it('flags SPF/DKIM/DMARC failures and Gmail SPAM label', () => {
    const report = analyzeEmailRisk({
      from: 'Billing <billing@vendor-portal.com>',
      subject: 'Invoice overdue',
      labelIds: ['SPAM', 'UNREAD'],
      authenticationResults: 'mx.google.com; spf=fail; dkim=fail; dmarc=fail',
      isFullAnalysis: true,
    });

    assert.equal(report.riskLevel, 'HIGH');
    assert.equal(report.authSummary.spf, 'fail');
    assert.equal(report.authSummary.dkim, 'fail');
    assert.equal(report.authSummary.dmarc, 'fail');
    assert.ok(report.reasons.some((r) => r.category === 'label'));
    assert.ok(report.reasons.some((r) => r.category === 'auth'));
  });

  it('detects display-name spoofing, lookalike domain, and Reply-To mismatch', () => {
    const report = analyzeEmailRisk({
      from: 'PayPal Security <alerts@paypa1-verify.xyz>',
      replyTo: 'collector@random-drop.top',
      returnPath: '<bounce@other-relay.tk>',
      subject: 'Urgent: verify your account within 24 hours',
      snippet: 'Your account has been suspended. Confirm your password immediately.',
      isFullAnalysis: false,
    });

    assert.equal(report.riskLevel, 'HIGH');
    assert.ok(report.reasons.some((r) => r.category === 'spoofing'));
    assert.ok(report.reasons.some((r) => r.category === 'language'));
  });

  it('detects punycode/IDN domains and risky TLDs', () => {
    const report = analyzeEmailRisk({
      from: 'Support <help@xn--pple-43d.xyz>',
      subject: 'Account notice',
      snippet: 'Please review your account.',
      isFullAnalysis: false,
    });

    assert.ok(report.score >= 28);
    assert.ok(report.reasons.some((r) => r.title.toLowerCase().includes('punycode')));
    assert.ok(report.reasons.some((r) => r.title.toLowerCase().includes('top-level domain')));
  });

  it('detects mismatched link text vs destination, shorteners, raw IP, and credential keywords', () => {
    const html = `
      <p>Please sign in:</p>
      <a href="http://192.168.10.45/login/verify-password">https://accounts.google.com/signin</a>
      <a href="https://bit.ly/3fakeReset">Reset now</a>
    `;
    const links = extractLinksFromEmail('', html);
    assert.equal(links.length, 2);

    const ipLink = links.find((l) => l.href.includes('192.168.10.45'))!;
    assert.equal(ipLink.isMismatched, true);
    assert.equal(ipLink.isRawIp, true);
    assert.equal(ipLink.hasCredentialKeywords, true);

    const shortLink = links.find((l) => l.href.includes('bit.ly'))!;
    assert.equal(shortLink.isShortener, true);

    const report = analyzeEmailRisk({
      from: 'IT Helpdesk <it@example-notify.com>',
      subject: 'Action required: verify password immediately',
      htmlBody: html,
      isFullAnalysis: true,
    });
    assert.equal(report.riskLevel, 'HIGH');
    assert.ok(report.reasons.some((r) => r.category === 'link'));
  });

  it('flags dangerous executables, double extensions, Office macros, and encrypted archives', () => {
    const report = analyzeEmailRisk({
      from: 'HR <hr@company.com>',
      subject: 'Updated payroll document — password is 1234',
      textBody: 'Open the attached zip archive using password: 1234. Keep this confidential.',
      attachments: [
        { filename: 'invoice.pdf.exe', mimeType: 'application/x-msdownload', size: 120000 },
        { filename: 'updater.bat', mimeType: 'application/x-bat', size: 8000 },
        { filename: 'timesheet.docm', mimeType: 'application/vnd.ms-word.document.macroEnabled.12', size: 42000 },
        { filename: 'documents.zip', mimeType: 'application/zip', size: 80000 },
      ],
      isFullAnalysis: true,
    });

    assert.equal(report.riskLevel, 'HIGH');
    assert.ok(report.reasons.some((r) => r.title.toLowerCase().includes('double-extension')));
    assert.ok(report.reasons.some((r) => r.title.toLowerCase().includes('dangerous')));
    assert.ok(report.reasons.some((r) => r.title.toLowerCase().includes('macro')));
    assert.ok(report.reasons.some((r) => r.title.toLowerCase().includes('archive')));
  });

  it('elevates to HIGH when external threat intel (Safe Browsing / VirusTotal) flags an indicator', () => {
    const report = analyzeEmailRisk({
      from: 'Updates <news@normal-sender.com>',
      subject: 'Weekly newsletter',
      textBody: 'Read our article today.',
      threatIntelFindings: [
        {
          source: 'google_safe_browsing',
          indicator: 'https://bad-site.example/phish',
          verdict: 'SOCIAL_ENGINEERING',
          detail: 'Flagged by Google Safe Browsing.',
        },
      ],
      isFullAnalysis: true,
    });

    assert.equal(report.riskLevel, 'HIGH');
    assert.ok(report.reasons.some((r) => r.category === 'intel'));
  });

  it('parses RFC 5322 From headers accurately', () => {
    const parsed = parseEmailAddress('"Microsoft Account Team" <alerts@account-security.example.com>');
    assert.equal(parsed.displayName, 'Microsoft Account Team');
    assert.equal(parsed.email, 'alerts@account-security.example.com');
    assert.equal(parsed.domain, 'account-security.example.com');
  });

  it('redacts OTP codes, passwords, API keys, OAuth tokens, and JWTs before AI analysis', () => {
    const sample =
      'Your verification code is 492817. Password: SuperSecret99! API key AIzaSyB1234567890abcdefghijk12345 token ya29.a0AfH6SMBxTestToken1234567890';
    const { redactedText, redactionCount } = redactEmailForAiAnalysis(sample);

    assert.ok(redactionCount >= 4);
    assert.equal(redactedText.includes('492817'), false);
    assert.equal(redactedText.includes('SuperSecret99!'), false);
    assert.equal(redactedText.includes('AIzaSyB1234567890'), false);
    assert.equal(redactedText.includes('ya29.a0AfH6SMBx'), false);
    assert.ok(redactedText.includes('[REDACTED_OTP]'));
    assert.ok(redactedText.includes('[REDACTED_SECRET]'));
    assert.ok(redactedText.includes('[REDACTED_API_KEY]'));
    assert.ok(redactedText.includes('[REDACTED_OAUTH_TOKEN]'));
  });
});
