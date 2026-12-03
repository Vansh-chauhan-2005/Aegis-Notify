/**
 * Pure, deterministic, explainable heuristic email risk analyzer.
 * Runs locally on metadata + snippet (inbox list) or full message (reader).
 * NEVER claims an email is "safe" — only "No warning signs found", "Low", "Medium", or "High".
 * Always presented with the honest label: "Heuristic check, not an antivirus."
 */

export type EmailRiskLevel = 'NO_WARNING_SIGNS' | 'LOW' | 'MEDIUM' | 'HIGH';

export interface EmailRiskReason {
  category: 'auth' | 'spoofing' | 'link' | 'attachment' | 'language' | 'label' | 'intel';
  severity: 'low' | 'medium' | 'high';
  title: string;
  detail: string;
}

export interface ExtractedEmailLink {
  displayText: string;
  href: string;
  domain: string;
  isMismatched: boolean;
  isShortener: boolean;
  isRawIp: boolean;
  isObfuscated: boolean;
  isPunycode: boolean;
  hasCredentialKeywords: boolean;
  flags: string[];
}

export interface EmailAttachmentSummary {
  filename: string;
  mimeType: string;
  size: number;
  attachmentId?: string;
  sha256?: string;
}

export interface EmailAuthSummary {
  spf: 'pass' | 'fail' | 'missing' | 'neutral';
  dkim: 'pass' | 'fail' | 'missing' | 'neutral';
  dmarc: 'pass' | 'fail' | 'missing' | 'neutral';
}

export interface ThreatIntelFinding {
  source: 'google_safe_browsing' | 'virustotal';
  indicator: string;
  verdict: string;
  detail: string;
}

export interface EmailRiskAnalysisInput {
  from: string;
  replyTo?: string;
  returnPath?: string;
  subject: string;
  snippet?: string;
  textBody?: string;
  htmlBody?: string;
  labelIds?: string[];
  authenticationResults?: string;
  receivedSpf?: string;
  dkimSignature?: string;
  attachments?: EmailAttachmentSummary[];
  threatIntelFindings?: ThreatIntelFinding[];
  isFullAnalysis?: boolean;
}

export interface EmailRiskReport {
  riskLevel: EmailRiskLevel;
  riskLabel: string;
  score: number;
  reasons: EmailRiskReason[];
  extractedLinks: ExtractedEmailLink[];
  authSummary: EmailAuthSummary;
  disclaimer: string;
}

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'rb.gy',
  'shorturl.at',
  'cutt.ly',
  'tiny.cc',
  'lnkd.in',
  'rebrand.ly',
  's.id',
  'v.gd',
  'adf.ly',
  'qr.ae',
]);

const RISKY_TLDS = new Set([
  'xyz',
  'top',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'zip',
  'mov',
  'click',
  'work',
  'loan',
  'buzz',
  'rest',
  'cfd',
  'sbs',
  'icu',
]);

const DANGEROUS_EXTENSIONS = new Set([
  'exe',
  'scr',
  'bat',
  'cmd',
  'js',
  'jse',
  'vbs',
  'vbe',
  'ps1',
  'lnk',
  'iso',
  'img',
  'jar',
  'msi',
  'hta',
  'apk',
  'com',
  'pif',
  'reg',
  'dll',
]);

const MACRO_OFFICE_EXTENSIONS = new Set(['docm', 'xlsm', 'pptm', 'dotm', 'xltm', 'xlam']);
const ARCHIVE_EXTENSIONS = new Set(['zip', 'rar', '7z', 'tar', 'gz', 'cab']);

const KNOWN_BRANDS: Array<{ keyword: string; officialDomains: string[] }> = [
  { keyword: 'paypal', officialDomains: ['paypal.com'] },
  { keyword: 'google', officialDomains: ['google.com', 'accounts.google.com', 'gmail.com', 'youtube.com'] },
  { keyword: 'microsoft', officialDomains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com'] },
  { keyword: 'apple', officialDomains: ['apple.com', 'icloud.com'] },
  { keyword: 'amazon', officialDomains: ['amazon.com', 'amazon.in', 'amazon.co.uk', 'aws.amazon.com'] },
  { keyword: 'netflix', officialDomains: ['netflix.com'] },
  { keyword: 'instagram', officialDomains: ['instagram.com', 'mail.instagram.com'] },
  { keyword: 'whatsapp', officialDomains: ['whatsapp.com', 'whatsapp.net'] },
  { keyword: 'facebook', officialDomains: ['facebook.com', 'facebookmail.com', 'meta.com'] },
  { keyword: 'chase', officialDomains: ['chase.com'] },
  { keyword: 'bank of america', officialDomains: ['bankofamerica.com'] },
  { keyword: 'wells fargo', officialDomains: ['wellsfargo.com'] },
  { keyword: 'hdfc', officialDomains: ['hdfcbank.com', 'hdfcbank.net'] },
  { keyword: 'icici', officialDomains: ['icicibank.com'] },
  { keyword: 'sbi', officialDomains: ['sbi.co.in', 'onlinesbi.sbi'] },
  { keyword: 'dhl', officialDomains: ['dhl.com'] },
  { keyword: 'fedex', officialDomains: ['fedex.com'] },
  { keyword: 'stripe', officialDomains: ['stripe.com'] },
  { keyword: 'github', officialDomains: ['github.com'] },
];

const LOOKALIKE_PATTERNS: Array<{ label: string; regex: RegExp; official: string }> = [
  { label: 'PayPal lookalike', regex: /(?:paypa1|paypai|p4ypal|pay-?pal-?(?:verify|secure|support|login))/i, official: 'paypal.com' },
  { label: 'Google lookalike', regex: /(?:g00gle|go0gle|g0ogle|goog1e|google-?(?:security|verify|support))/i, official: 'google.com' },
  { label: 'Microsoft lookalike', regex: /(?:micros0ft|rnicrosoft|mircosoft|microsoft-?(?:verify|support|login))/i, official: 'microsoft.com' },
  { label: 'Amazon lookalike', regex: /(?:arnazon|amaz0n|amazon-?(?:verify|security|billing))/i, official: 'amazon.com' },
  { label: 'Apple lookalike', regex: /(?:app1e|appl3|apple-?(?:id-?verify|support|icloud-?security))/i, official: 'apple.com' },
  { label: 'Instagram/Meta lookalike', regex: /(?:instagrarn|1nstagram|faceb00k|rn3ta)/i, official: 'instagram.com' },
  { label: 'rn-as-m glyph lookalike', regex: /(?:rnicrosoft|arnazon|instagrarn|gmai1|bankofarnerica)/i, official: 'official brand domain' },
];

const CREDENTIAL_KEYWORDS_RE =
  /(?:verify|login|log-in|signin|sign-in|password|passwd|account-?suspend|confirm-?identity|unlock-?account|update-?billing|webscr|auth-?check|validate-?account)/i;

export function parseEmailAddress(headerValue: string): {
  displayName: string;
  email: string;
  domain: string;
} {
  const raw = String(headerValue || '').trim();
  const angleMatch = raw.match(/^(.*?)<\s*([^<>\s]+@[^<>\s]+)\s*>/);
  if (angleMatch) {
    const displayName = angleMatch[1].replace(/^["'\s]+|["'\s]+$/g, '').trim();
    const email = angleMatch[2].toLowerCase().trim();
    const domain = email.split('@')[1] || '';
    return { displayName, email, domain };
  }
  const bareMatch = raw.match(/([^\s<>,"']+@[^\s<>,"']+)/);
  const email = bareMatch ? bareMatch[1].toLowerCase().trim() : '';
  const domain = email.split('@')[1] || '';
  return { displayName: '', email, domain };
}

function getRegistrableBaseDomain(domain: string): string {
  const clean = domain.toLowerCase().replace(/\.$/, '');
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;
  const lastTwo = parts.slice(-2).join('.');
  // Handle common second-level country TLDs (co.uk, co.in, com.au, etc.)
  if (/^(co|com|org|net|gov|ac)\.[a-z]{2}$/.test(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

function domainsMatch(domainA: string, domainB: string): boolean {
  if (!domainA || !domainB) return true;
  const a = domainA.toLowerCase();
  const b = domainB.toLowerCase();
  if (a === b) return true;
  return getRegistrableBaseDomain(a) === getRegistrableBaseDomain(b);
}

function isOfficialBrandDomain(domain: string, officialDomains: string[]): boolean {
  const lower = domain.toLowerCase();
  return officialDomains.some((d) => lower === d || lower.endsWith(`.${d}`));
}

function isRawIpHost(hostname: string): boolean {
  const clean = hostname.replace(/^\[|\]$/g, '');
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean)) return true;
  if (/^[0-9a-f:]+$/i.test(clean) && clean.includes(':')) return true;
  // Decimal/hex encoded IPv4
  if (/^\d{8,10}$/.test(clean) || /^0x[0-9a-f]+$/i.test(clean)) return true;
  return false;
}

function safeParseUrl(rawHref: string): URL | null {
  try {
    const trimmed = rawHref.trim();
    if (!/^https?:\/\//i.test(trimmed)) return null;
    return new URL(trimmed);
  } catch {
    return null;
  }
}

function decodeHtmlEntitiesMinimal(str: string): string {
  return str
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/&#x27;/gi, "'");
}

function analyzeSingleLink(hrefRaw: string, displayTextRaw: string): ExtractedEmailLink | null {
  const href = decodeHtmlEntitiesMinimal(hrefRaw).trim();
  const parsed = safeParseUrl(href);
  if (!parsed) return null;

  const domain = parsed.hostname.toLowerCase();
  const displayText = decodeHtmlEntitiesMinimal(displayTextRaw)
    .replace(/<[^>]+>/g, '')
    .replace(/\s+/g, ' ')
    .trim();

  const flags: string[] = [];

  // 1. Display text looks like a URL or domain, but points to a DIFFERENT domain
  let isMismatched = false;
  if (displayText) {
    const textUrlMatch = displayText.match(
      /(?:https?:\/\/)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{2,})+)/i
    );
    if (textUrlMatch && textUrlMatch[1]) {
      const shownDomain = textUrlMatch[1].toLowerCase().replace(/^www\./, '');
      const realDomain = domain.replace(/^www\./, '');
      // Avoid flagging file names like "invoice.pdf" as mismatched domains unless TLD looks like web TLD
      const looksLikeWebDomain = /\.(com|org|net|io|co|gov|edu|in|uk|de|fr|ca|au|app|dev|ai|me|xyz|top|bank|info|biz)$/i.test(
        shownDomain
      );
      if (looksLikeWebDomain && !domainsMatch(shownDomain, realDomain)) {
        isMismatched = true;
        flags.push(`Text shows "${shownDomain}" but links to "${realDomain}"`);
      }
    }
  }

  // 2. URL shortener
  const baseDomain = getRegistrableBaseDomain(domain);
  const isShortener = URL_SHORTENERS.has(domain) || URL_SHORTENERS.has(baseDomain);
  if (isShortener) {
    flags.push('Uses a URL shortener that hides the true destination');
  }

  // 3. Raw IP address host
  const isRawIp = isRawIpHost(domain);
  if (isRawIp) {
    flags.push('Links directly to a raw IP address instead of a domain name');
  }

  // 4. Punycode / IDN homograph
  const isPunycode = domain.includes('xn--') || /[^\x00-\x7F]/.test(domain);
  if (isPunycode) {
    flags.push('Uses Punycode / internationalized characters (possible lookalike domain)');
  }

  // 5. Obfuscated / very long URL
  const encodedMatches = href.match(/%[0-9a-f]{2}/gi) || [];
  const hasUserInfoTrick = Boolean(parsed.username || parsed.password || href.includes('@'));
  const isObfuscated = href.length > 220 || encodedMatches.length >= 8 || hasUserInfoTrick;
  if (hasUserInfoTrick) {
    flags.push('Contains "@" user-info obfuscation in URL');
  } else if (href.length > 220 || encodedMatches.length >= 8) {
    flags.push('Unusually long or heavily encoded URL');
  }

  // 6. Credential-harvesting keywords in URL path/host
  const hostAndPath = `${domain}${parsed.pathname}${parsed.search}`;
  const hasCredentialKeywords = CREDENTIAL_KEYWORDS_RE.test(hostAndPath);
  if (hasCredentialKeywords && (isMismatched || isShortener || isRawIp || isPunycode || !KNOWN_BRANDS.some((b) => isOfficialBrandDomain(domain, b.officialDomains)))) {
    flags.push('URL contains account-verification or login harvesting keywords');
  }

  return {
    displayText: displayText || href,
    href,
    domain,
    isMismatched,
    isShortener,
    isRawIp,
    isObfuscated,
    isPunycode,
    hasCredentialKeywords,
    flags,
  };
}

export function extractLinksFromEmail(textBody?: string, htmlBody?: string): ExtractedEmailLink[] {
  const seen = new Set<string>();
  const links: ExtractedEmailLink[] = [];

  const pushUnique = (item: ExtractedEmailLink | null) => {
    if (!item) return;
    const key = `${item.href}::${item.displayText}`;
    if (seen.has(key)) return;
    seen.add(key);
    links.push(item);
  };

  if (htmlBody) {
    const anchorRe = /<a\b[^>]*?\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))[^>]*>([\s\S]*?)<\/a>/gi;
    let m: RegExpExecArray | null;
    while ((m = anchorRe.exec(htmlBody)) !== null) {
      const rawHref = m[1] || m[2] || m[3] || '';
      const inner = m[4] || '';
      pushUnique(analyzeSingleLink(rawHref, inner));
      if (links.length >= 40) break;
    }
  }

  const plainSource = `${textBody || ''}`;
  if (plainSource) {
    const urlRe = /https?:\/\/[^\s<>"')\]}]+/gi;
    let m: RegExpExecArray | null;
    while ((m = urlRe.exec(plainSource)) !== null) {
      const cleaned = m[0].replace(/[.,;:!?]+$/, '');
      if (!links.some((existing) => existing.href === cleaned)) {
        pushUnique(analyzeSingleLink(cleaned, cleaned));
      }
      if (links.length >= 40) break;
    }
  }

  return links;
}

function parseAuthHeader(authResults?: string, receivedSpf?: string, dkimSig?: string): EmailAuthSummary {
  const ar = String(authResults || '').toLowerCase();
  const rspf = String(receivedSpf || '').toLowerCase();

  const detect = (key: 'spf' | 'dkim' | 'dmarc'): 'pass' | 'fail' | 'missing' | 'neutral' => {
    const m = ar.match(new RegExp(`\\b${key}\\s*=\\s*([a-z]+)`));
    if (m) {
      const v = m[1];
      if (v === 'pass') return 'pass';
      if (v === 'fail' || v === 'softfail' || v === 'hardfail' || v === 'permerror' || v === 'temperror') {
        return 'fail';
      }
      return 'neutral';
    }
    if (key === 'spf' && rspf) {
      if (rspf.startsWith('pass')) return 'pass';
      if (rspf.startsWith('fail') || rspf.startsWith('softfail')) return 'fail';
      return 'neutral';
    }
    if (key === 'dkim' && dkimSig) {
      return 'neutral';
    }
    return 'missing';
  };

  return {
    spf: detect('spf'),
    dkim: detect('dkim'),
    dmarc: detect('dmarc'),
  };
}

export function analyzeEmailRisk(input: EmailRiskAnalysisInput): EmailRiskReport {
  const reasons: EmailRiskReason[] = [];
  let score = 0;

  const addReason = (reason: EmailRiskReason, points: number) => {
    if (!reasons.some((r) => r.title === reason.title && r.detail === reason.detail)) {
      reasons.push(reason);
      score += points;
    }
  };

  const fromParsed = parseEmailAddress(input.from);
  const replyToParsed = input.replyTo ? parseEmailAddress(input.replyTo) : null;
  const returnPathParsed = input.returnPath ? parseEmailAddress(input.returnPath) : null;
  const labels = (input.labelIds || []).map((l) => l.toUpperCase());

  // 1. Gmail SPAM / Phishing labels
  if (labels.includes('SPAM') || labels.some((l) => l.includes('PHISH'))) {
    addReason(
      {
        category: 'label',
        severity: 'high',
        title: 'Flagged by Gmail as Spam / Suspicious',
        detail: 'Gmail labeled this message as SPAM or suspicious.',
      },
      45
    );
  }

  // 2. Authentication-Results / SPF / DKIM / DMARC
  const authSummary = parseAuthHeader(
    input.authenticationResults,
    input.receivedSpf,
    input.dkimSignature
  );

  if (input.authenticationResults || input.receivedSpf || input.isFullAnalysis) {
    if (authSummary.spf === 'fail') {
      addReason(
        {
          category: 'auth',
          severity: 'high',
          title: 'SPF sender check failed',
          detail: 'The sending mail server is not authorized by the sender domain (SPF fail).',
        },
        28
      );
    }
    if (authSummary.dkim === 'fail') {
      addReason(
        {
          category: 'auth',
          severity: 'high',
          title: 'DKIM cryptographic signature failed',
          detail: 'The message signature did not verify, meaning headers or content may be forged or altered.',
        },
        28
      );
    }
    if (authSummary.dmarc === 'fail') {
      addReason(
        {
          category: 'auth',
          severity: 'high',
          title: 'DMARC policy check failed',
          detail: 'The sender domain DMARC alignment check failed — a strong sign of sender spoofing.',
        },
        32
      );
    }
    if (
      input.isFullAnalysis &&
      authSummary.spf === 'missing' &&
      authSummary.dkim === 'missing' &&
      authSummary.dmarc === 'missing'
    ) {
      addReason(
        {
          category: 'auth',
          severity: 'low',
          title: 'Missing email authentication headers',
          detail: 'No SPF, DKIM, or DMARC verification results were present on this message.',
        },
        10
      );
    }
  }

  // 3. From vs Reply-To / Return-Path mismatch
  if (replyToParsed?.domain && fromParsed.domain && !domainsMatch(fromParsed.domain, replyToParsed.domain)) {
    addReason(
      {
        category: 'spoofing',
        severity: 'medium',
        title: 'Reply-To domain differs from From address',
        detail: `Replies would go to "${replyToParsed.email}" instead of "${fromParsed.domain}".`,
      },
      18
    );
  }

  if (returnPathParsed?.domain && fromParsed.domain && !domainsMatch(fromParsed.domain, returnPathParsed.domain)) {
    // Only medium-low since mailing lists / ESPs sometimes use bounce domains, higher if auth also failed
    const authFailed = authSummary.spf === 'fail' || authSummary.dmarc === 'fail';
    addReason(
      {
        category: 'spoofing',
        severity: authFailed ? 'high' : 'low',
        title: 'Return-Path does not match sender domain',
        detail: `Envelope Return-Path is "${returnPathParsed.domain}" while From claims "${fromParsed.domain}".`,
      },
      authFailed ? 22 : 8
    );
  }

  // 4. Display-name spoofing, lookalike domains, punycode, risky TLDs
  if (fromParsed.domain) {
    if (fromParsed.domain.includes('xn--') || /[^\x00-\x7F]/.test(fromParsed.domain)) {
      addReason(
        {
          category: 'spoofing',
          severity: 'high',
          title: 'Sender uses a Punycode / IDN domain',
          detail: `Sender domain "${fromParsed.domain}" contains encoded non-ASCII characters often used in lookalike attacks.`,
        },
        32
      );
    }

    const tld = fromParsed.domain.split('.').pop() || '';
    if (RISKY_TLDS.has(tld)) {
      addReason(
        {
          category: 'spoofing',
          severity: 'low',
          title: `Sender uses an uncommon top-level domain (.${tld})`,
          detail: `Domain "${fromParsed.domain}" ends in .${tld}, which is frequently abused in phishing campaigns.`,
        },
        12
      );
    }

    for (const pat of LOOKALIKE_PATTERNS) {
      if (pat.regex.test(fromParsed.domain)) {
        addReason(
          {
            category: 'spoofing',
            severity: 'high',
            title: `Lookalike sender domain (${pat.label})`,
            detail: `Sender domain "${fromParsed.domain}" mimics "${pat.official}".`,
          },
          40
        );
        break;
      }
    }

    const lowerDisplay = fromParsed.displayName.toLowerCase();
    if (lowerDisplay) {
      for (const brand of KNOWN_BRANDS) {
        if (
          lowerDisplay.includes(brand.keyword) &&
          !isOfficialBrandDomain(fromParsed.domain, brand.officialDomains)
        ) {
          addReason(
            {
              category: 'spoofing',
              severity: 'high',
              title: 'Display-name spoofing detected',
              detail: `Display name "${fromParsed.displayName}" claims to be ${brand.keyword}, but the actual address is "${fromParsed.email}".`,
            },
            35
          );
          break;
        }
      }

      // Display name contains an email address that doesn't match the real email
      const embeddedEmail = fromParsed.displayName.match(/([a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,})/i);
      if (embeddedEmail && embeddedEmail[1].toLowerCase() !== fromParsed.email) {
        addReason(
          {
            category: 'spoofing',
            severity: 'high',
            title: 'Fake email address hidden inside display name',
            detail: `Display name displays "${embeddedEmail[1]}", but the real sender is "${fromParsed.email}".`,
          },
          36
        );
      }
    }
  }

  // 5. Link analysis
  const extractedLinks = extractLinksFromEmail(
    input.textBody || input.snippet,
    input.htmlBody
  );

  let flaggedMismatched = false;
  let flaggedRawIp = false;
  let flaggedShortener = false;
  let flaggedPunycodeLink = false;
  let flaggedCredLink = false;
  let flaggedLookalikeLink = false;

  for (const link of extractedLinks) {
    if (link.isMismatched && !flaggedMismatched) {
      flaggedMismatched = true;
      addReason(
        {
          category: 'link',
          severity: 'high',
          title: 'Link text does not match actual destination',
          detail: link.flags.find((f) => f.includes('Text shows')) || `Link redirects to ${link.domain}.`,
        },
        36
      );
    }
    if (link.isRawIp && !flaggedRawIp) {
      flaggedRawIp = true;
      addReason(
        {
          category: 'link',
          severity: 'high',
          title: 'Link points to a raw IP address',
          detail: `Suspicious link goes directly to IP host "${link.domain}".`,
        },
        32
      );
    }
    if (link.isPunycode && !flaggedPunycodeLink) {
      flaggedPunycodeLink = true;
      addReason(
        {
          category: 'link',
          severity: 'high',
          title: 'Link uses a Punycode / IDN domain',
          detail: `Link domain "${link.domain}" uses encoded international characters.`,
        },
        30
      );
    }
    if (link.isShortener && !flaggedShortener) {
      flaggedShortener = true;
      addReason(
        {
          category: 'link',
          severity: 'medium',
          title: 'Contains shortened URL',
          detail: `Shortener "${link.domain}" masks the real website destination.`,
        },
        16
      );
    }
    if (!flaggedLookalikeLink) {
      for (const pat of LOOKALIKE_PATTERNS) {
        if (pat.regex.test(link.domain)) {
          flaggedLookalikeLink = true;
          addReason(
            {
              category: 'link',
              severity: 'high',
              title: `Lookalike domain in link (${pat.label})`,
              detail: `Link domain "${link.domain}" mimics "${pat.official}".`,
            },
            38
          );
          break;
        }
      }
    }
    if (link.hasCredentialKeywords && !flaggedCredLink) {
      const isKnownOfficial = KNOWN_BRANDS.some((b) =>
        isOfficialBrandDomain(link.domain, b.officialDomains)
      );
      if (!isKnownOfficial) {
        flaggedCredLink = true;
        addReason(
          {
            category: 'link',
            severity: 'medium',
            title: 'Link URL uses credential-harvesting keywords',
            detail: `Link to "${link.domain}" contains login/verify/password phrasing.`,
          },
          18
        );
      }
    }
    if (link.isObfuscated) {
      addReason(
        {
          category: 'link',
          severity: 'medium',
          title: 'Obfuscated or unusually long link URL',
          detail: `Link to "${link.domain}" is heavily encoded or uses "@" redirection syntax.`,
        },
        16
      );
    }
  }

  // 6. Attachment analysis (metadata only — never executes or downloads)
  const attachments = input.attachments || [];
  for (const att of attachments) {
    const name = String(att.filename || '').trim();
    if (!name) continue;
    const lowerName = name.toLowerCase();
    const parts = lowerName.split('.').filter(Boolean);
    const ext = parts.length > 1 ? parts[parts.length - 1] : '';
    const prevExt = parts.length > 2 ? parts[parts.length - 2] : '';

    if (parts.length >= 3 && DANGEROUS_EXTENSIONS.has(ext) && ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'jpg', 'png', 'txt'].includes(prevExt)) {
      addReason(
        {
          category: 'attachment',
          severity: 'high',
          title: `Disguised double-extension attachment (${name})`,
          detail: `File pretends to be ".${prevExt}" but is actually an executable ".${ext}" file.`,
        },
        55
      );
    } else if (DANGEROUS_EXTENSIONS.has(ext)) {
      addReason(
        {
          category: 'attachment',
          severity: 'high',
          title: `Dangerous executable/script attachment (.${ext})`,
          detail: `Attachment "${name}" is a high-risk executable, script, or installer type.`,
        },
        48
      );
    } else if (MACRO_OFFICE_EXTENSIONS.has(ext)) {
      addReason(
        {
          category: 'attachment',
          severity: 'high',
          title: `Macro-enabled Office document (.${ext})`,
          detail: `Attachment "${name}" can contain embedded macros commonly used to deliver malware.`,
        },
        38
      );
    } else if (ARCHIVE_EXTENSIONS.has(ext)) {
      const mime = String(att.mimeType || '').toLowerCase();
      const mimeMismatch =
        mime && !mime.includes('zip') && !mime.includes('archive') && !mime.includes('compressed') && !mime.includes('octet-stream') && !mime.includes('rar') && !mime.includes('7z');
      const mentionsPassword = /\b(password|passcode|pw|unlock|encrypted)\b/i.test(
        `${input.subject} ${input.snippet || ''} ${input.textBody || ''}`
      );
      if (mimeMismatch || mentionsPassword) {
        addReason(
          {
            category: 'attachment',
            severity: 'high',
            title: `Suspicious archive attachment (${name})`,
            detail: mentionsPassword
              ? `Archive "${name}" appears to be password-protected/encrypted to bypass scanners.`
              : `Archive "${name}" has an unexpected MIME type (${att.mimeType}).`,
          },
          38
        );
      } else {
        addReason(
          {
            category: 'attachment',
            severity: 'low',
            title: `Compressed archive attachment (.${ext})`,
            detail: `Attachment "${name}" is an archive file; verify the sender before extracting.`,
          },
          12
        );
      }
    }
  }

  // 7. Social-engineering & phishing language heuristics
  const combinedText = `${input.subject || ''}\n${input.snippet || ''}\n${input.textBody || ''}`;

  if (/\b(verify your password|confirm your password|enter your password|share your otp|send (?:me )?the (?:otp|verification code|2fa code)|seed phrase|recovery phrase|private key)\b/i.test(combinedText)) {
    addReason(
      {
        category: 'language',
        severity: 'high',
        title: 'Requests passwords, OTPs, or secret keys',
        detail: 'Legitimate services never ask you to reply with or enter passwords/OTPs from an email.',
      },
      38
    );
  }

  if (/\b(gift card|itunes card|google play card|wire transfer|urgent payment|bitcoin|crypto wallet|usdt|send money immediately)\b/i.test(combinedText)) {
    addReason(
      {
        category: 'language',
        severity: 'high',
        title: 'Suspicious payment or gift-card request',
        detail: 'Mentions gift cards, urgent wire transfers, or cryptocurrency payments.',
      },
      34
    );
  }

  if (/\b(do not tell anyone|keep this (?:strictly )?confidential|don'?t discuss this|secretly)\b/i.test(combinedText)) {
    addReason(
      {
        category: 'language',
        severity: 'medium',
        title: 'Secrecy / isolation pressure language',
        detail: 'Tells the recipient not to tell anyone — a common CEO-fraud and scam tactic.',
      },
      24
    );
  }

  if (/\b(account (?:has been |will be )?(?:suspended|locked|closed|terminated)|act immediately|within 24 hours|final warning|immediate action required|unusual sign-?in (?:attempt|activity)|unauthorized login)\b/i.test(combinedText)) {
    addReason(
      {
        category: 'language',
        severity: 'medium',
        title: 'Urgency or fake security-alert pressure',
        detail: 'Uses high-pressure deadlines or account-suspension threats to rush a click.',
      },
      20
    );
  }

  // 8. Optional server-side Threat Intel (Google Safe Browsing / VirusTotal)
  for (const finding of input.threatIntelFindings || []) {
    addReason(
      {
        category: 'intel',
        severity: 'high',
        title:
          finding.source === 'google_safe_browsing'
            ? `Google Safe Browsing alert (${finding.verdict})`
            : `VirusTotal hash alert (${finding.verdict})`,
        detail: `${finding.indicator}: ${finding.detail}`,
      },
      60
    );
  }

  const clampedScore = Math.min(100, Math.max(0, Math.round(score)));

  let riskLevel: EmailRiskLevel = 'NO_WARNING_SIGNS';
  let riskLabel = 'No warning signs found';
  if (clampedScore >= 55 || reasons.some((r) => r.category === 'intel')) {
    riskLevel = 'HIGH';
    riskLabel = 'High Risk';
  } else if (clampedScore >= 28) {
    riskLevel = 'MEDIUM';
    riskLabel = 'Medium Risk';
  } else if (clampedScore >= 10) {
    riskLevel = 'LOW';
    riskLabel = 'Low Risk';
  }

  return {
    riskLevel,
    riskLabel,
    score: clampedScore,
    reasons,
    extractedLinks,
    authSummary,
    disclaimer: 'Heuristic check, not an antivirus.',
  };
}

/**
 * Redacts OTP codes, passwords, API keys, JWTs, PEM keys, and passphrases BEFORE
 * sending an explicitly user-clicked email summary to the AI Assistant.
 */
export function redactEmailForAiAnalysis(rawText: string): {
  redactedText: string;
  redactionCount: number;
} {
  let text = String(rawText || '');
  let count = 0;

  const rules: Array<{ re: RegExp; replacement: string }> = [
    { re: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/gi, replacement: '[REDACTED_PRIVATE_KEY]' },
    { re: /\bAIza[0-9A-Za-z_-]{20,}\b/g, replacement: '[REDACTED_API_KEY]' },
    { re: /\bsk-[A-Za-z0-9_-]{16,}\b/g, replacement: '[REDACTED_API_KEY]' },
    { re: /\bya29\.[0-9A-Za-z._-]{16,}\b/g, replacement: '[REDACTED_OAUTH_TOKEN]' },
    { re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, replacement: '[REDACTED_JWT]' },
    { re: /\b((?:otp|one[- ]time[- ]passcode|verification code|security code|2fa code|pin)\s*(?:is|:|#|-)?\s*)\d{4,8}\b/gi, replacement: '$1[REDACTED_OTP]' },
    { re: /\b((?:password|passcode|passphrase|secret key|recovery phrase)\s*(?:is|:|=)\s*)\S+/gi, replacement: '$1[REDACTED_SECRET]' },
  ];

  for (const rule of rules) {
    text = text.replace(rule.re, (...args) => {
      count += 1;
      if (rule.replacement.includes('$1') && typeof args[1] === 'string') {
        return rule.replacement.replace('$1', args[1]);
      }
      return rule.replacement;
    });
  }

  return { redactedText: text, redactionCount: count };
}
