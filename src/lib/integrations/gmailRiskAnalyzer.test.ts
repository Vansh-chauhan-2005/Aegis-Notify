import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeEmailRisk } from './emailThreatAnalyzer';

describe('gmailRiskAnalyzer — analyzeEmailRisk unit tests', () => {
  it('returns NO_WARNING_SIGNS for a clean email with passing SPF/DKIM/DMARC and safe metadata', () => {
    const report = analyzeEmailRisk({
      from: 'GitHub <notifications@github.com>',
      subject: 'Pull request #42 merged',
      snippet: 'Your pull request has been merged into main.',
      textBody: 'Review changes at https://github.com/org/repo/pull/42',
      htmlBody: '<p>Review changes at <a href="https://github.com/org/repo/pull/42">https://github.com/org/repo/pull/42</a></p>',
      authenticationResults: 'mx.google.com; spf=pass; dkim=pass; dmarc=pass',
      attachments: [{ filename: 'release-notes.pdf', mimeType: 'application/pdf', size: 24576 }],
      isFullAnalysis: true,
    });

    assert.equal(report.riskLevel, 'NO_WARNING_SIGNS');
    assert.equal(report.riskLabel, 'No warning signs found');
    assert.equal(report.score, 0);
    assert.equal(report.reasons.length, 0);
    assert.equal(report.authSummary.spf, 'pass');
    assert.equal(report.authSummary.dkim, 'pass');
    assert.equal(report.authSummary.dmarc, 'pass');
    assert.match(report.disclaimer, /Heuristic check, not an antivirus/i);
  });

  describe('SPF and DKIM authentication failures', () => {
    it('flags SPF fail from Authentication-Results and Received-SPF headers', () => {
      const report = analyzeEmailRisk({
        from: 'Billing <billing@acme-corp.example>',
        subject: 'Monthly statement',
        snippet: 'Your monthly summary is ready.',
        authenticationResults: 'mx.google.com; spf=fail (sender IP not authorized); dkim=pass; dmarc=pass',
        isFullAnalysis: true,
      });

      assert.equal(report.authSummary.spf, 'fail');
      assert.equal(report.authSummary.dkim, 'pass');
      assert.ok(
        report.reasons.some(
          (r) => r.category === 'auth' && r.severity === 'high' && /SPF/i.test(r.title)
        )
      );
      assert.ok(report.score >= 28);

      // Also verify fallback Received-SPF header detection when Authentication-Results omits SPF
      const receivedSpfReport = analyzeEmailRisk({
        from: 'Billing <billing@acme-corp.example>',
        subject: 'Monthly statement',
        receivedSpf: 'softfail (google.com: domain does not designate 198.51.100.4 as permitted sender)',
        isFullAnalysis: true,
      });
      assert.equal(receivedSpfReport.authSummary.spf, 'fail');
      assert.ok(receivedSpfReport.reasons.some((r) => r.category === 'auth' && /SPF/i.test(r.title)));
    });

    it('flags DKIM signature failure', () => {
      const report = analyzeEmailRisk({
        from: 'Updates <updates@acme-corp.example>',
        subject: 'Weekly digest',
        authenticationResults: 'mx.google.com; spf=pass; dkim=fail (body hash did not verify); dmarc=pass',
        isFullAnalysis: true,
      });

      assert.equal(report.authSummary.spf, 'pass');
      assert.equal(report.authSummary.dkim, 'fail');
      assert.ok(
        report.reasons.some(
          (r) => r.category === 'auth' && r.severity === 'high' && /DKIM/i.test(r.title)
        )
      );
      assert.ok(report.score >= 28);
    });

    it('escalates to HIGH risk when both SPF and DKIM fail', () => {
      const report = analyzeEmailRisk({
        from: 'Alerts <alerts@acme-corp.example>',
        subject: 'Account notice',
        authenticationResults: 'mx.google.com; spf=fail; dkim=fail; dmarc=fail',
        isFullAnalysis: true,
      });

      assert.equal(report.authSummary.spf, 'fail');
      assert.equal(report.authSummary.dkim, 'fail');
      assert.equal(report.authSummary.dmarc, 'fail');
      assert.equal(report.riskLevel, 'HIGH');
      assert.ok(report.reasons.some((r) => /SPF/i.test(r.title)));
      assert.ok(report.reasons.some((r) => /DKIM/i.test(r.title)));
      assert.ok(report.reasons.some((r) => /DMARC/i.test(r.title)));
    });
  });

  describe('Display-name spoofing', () => {
    it('detects a known brand impersonated in the display name from an unofficial domain', () => {
      const report = analyzeEmailRisk({
        from: 'PayPal Security Team <alerts@external-mailer.example>',
        subject: 'Account review notice',
        snippet: 'Please review your recent sign-in activity.',
        authenticationResults: 'mx.google.com; spf=pass; dkim=pass; dmarc=pass',
      });

      assert.ok(
        report.reasons.some(
          (r) =>
            r.category === 'spoofing' &&
            r.severity === 'high' &&
            /Display-name spoofing detected/i.test(r.title)
        )
      );
      assert.ok(report.score >= 35);
    });

    it('detects a fake email address hidden inside the display name', () => {
      const report = analyzeEmailRisk({
        from: '"support@microsoft.com" <phisher@untrusted-host.example>',
        subject: 'Password notification',
        snippet: 'Please confirm your credentials.',
      });

      assert.ok(
        report.reasons.some(
          (r) =>
            r.category === 'spoofing' &&
            r.severity === 'high' &&
            /Fake email address hidden inside display name/i.test(r.title)
        )
      );
      assert.equal(report.riskLevel, 'HIGH');
    });

    it('does not flag official brand domains as display-name spoofing', () => {
      const report = analyzeEmailRisk({
        from: 'PayPal Service <service@paypal.com>',
        subject: 'Receipt for your payment',
        snippet: 'Thank you for using PayPal.',
        authenticationResults: 'mx.google.com; spf=pass; dkim=pass; dmarc=pass',
      });

      assert.equal(
        report.reasons.some((r) => r.category === 'spoofing'),
        false
      );
      assert.equal(report.riskLevel, 'NO_WARNING_SIGNS');
    });
  });

  describe('Dangerous attachments', () => {
    it('flags executable and script attachments (.exe, .ps1, .vbs)', () => {
      const report = analyzeEmailRisk({
        from: 'Sender <sender@company.example>',
        subject: 'Installer attached',
        attachments: [
          { filename: 'update_tool.exe', mimeType: 'application/x-msdownload', size: 120_000 },
          { filename: 'run_check.ps1', mimeType: 'text/plain', size: 4_096 },
        ],
        isFullAnalysis: true,
      });

      const attReasons = report.reasons.filter((r) => r.category === 'attachment');
      assert.ok(attReasons.some((r) => r.severity === 'high' && /\.exe/i.test(r.title)));
      assert.ok(attReasons.some((r) => r.severity === 'high' && /\.ps1/i.test(r.title)));
      assert.equal(report.riskLevel, 'HIGH');
    });

    it('flags disguised double-extension attachments like invoice.pdf.exe', () => {
      const report = analyzeEmailRisk({
        from: 'Accounting <billing@vendor.example>',
        subject: 'Invoice attached',
        attachments: [
          { filename: 'invoice_2026.pdf.exe', mimeType: 'application/octet-stream', size: 88_000 },
        ],
        isFullAnalysis: true,
      });

      assert.ok(
        report.reasons.some(
          (r) =>
            r.category === 'attachment' &&
            r.severity === 'high' &&
            /double-extension/i.test(r.title)
        )
      );
      assert.ok(report.score >= 55);
    });

    it('flags macro-enabled Office documents and password-protected archives', () => {
      const report = analyzeEmailRisk({
        from: 'Docs <docs@partner.example>',
        subject: 'Protected document (password inside)',
        textBody: 'Use password 4421 to unlock the zip file.',
        attachments: [
          {
            filename: 'quarterly_report.xlsm',
            mimeType: 'application/vnd.ms-excel.sheet.macroEnabled.12',
            size: 51_200,
          },
          { filename: 'details.zip', mimeType: 'application/zip', size: 32_000 },
        ],
        isFullAnalysis: true,
      });

      assert.ok(
        report.reasons.some(
          (r) => r.category === 'attachment' && /Macro-enabled Office document/i.test(r.title)
        )
      );
      assert.ok(
        report.reasons.some(
          (r) => r.category === 'attachment' && /Suspicious archive attachment/i.test(r.title)
        )
      );
      assert.equal(report.riskLevel, 'HIGH');
    });
  });

  describe('Mismatched URL link text', () => {
    it('flags HTML links where displayed URL domain differs from the actual href domain', () => {
      const report = analyzeEmailRisk({
        from: 'Alerts <alerts@mailer.example>',
        subject: 'Review your account link',
        htmlBody:
          '<p>Open <a href="https://credential-collector.example/portal">https://accounts.google.com/security</a> to review.</p>',
        authenticationResults: 'mx.google.com; spf=pass; dkim=pass; dmarc=pass',
        isFullAnalysis: true,
      });

      assert.equal(report.extractedLinks.length, 1);
      assert.equal(report.extractedLinks[0].domain, 'credential-collector.example');
      assert.equal(report.extractedLinks[0].isMismatched, true);
      assert.ok(
        report.reasons.some(
          (r) =>
            r.category === 'link' &&
            r.severity === 'high' &&
            /Link text does not match actual destination/i.test(r.title)
        )
      );
      assert.ok(report.score >= 36);
    });

    it('does not flag HTML links when displayed URL domain matches the actual href registrable domain', () => {
      const report = analyzeEmailRisk({
        from: 'Security <security@github.com>',
        subject: 'Security settings link',
        htmlBody:
          '<p>Visit <a href="https://docs.github.com/en/authentication">https://github.com/settings</a> for details.</p>',
        authenticationResults: 'mx.google.com; spf=pass; dkim=pass; dmarc=pass',
        isFullAnalysis: true,
      });

      assert.equal(report.extractedLinks.length, 1);
      assert.equal(report.extractedLinks[0].isMismatched, false);
      assert.equal(
        report.reasons.some((r) => /Link text does not match actual destination/i.test(r.title)),
        false
      );
    });
  });
});
