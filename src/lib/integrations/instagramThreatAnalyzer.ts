/**
 * Read-only Instagram unknown-sender trust classifier & threat analyzer.
 * Reuses URL extraction and AI redaction helpers from the existing Gmail risk analyzer
 * (src/lib/integrations/emailThreatAnalyzer.ts) so heuristics stay unified and consistent.
 *
 * Pure module (no Node-only APIs) — safe to run on both server and client and easy to unit-test.
 */

import {
  extractLinksFromEmail,
  redactEmailForAiAnalysis,
  type ExtractedEmailLink,
} from './emailThreatAnalyzer.js';

export type InstagramSenderTrustLevel = 'trusted' | 'known' | 'unknown' | 'muted';
export type InstagramRiskLevel = 'NO_WARNING_SIGNS' | 'LOW' | 'MEDIUM' | 'HIGH';
export type InstagramSensitivity = 'normal' | 'strict';

export interface InstagramAttachmentMeta {
  type: string;
  name?: string;
  urlHost?: string;
  mimeType?: string;
}

export interface InstagramSenderProfileSignals {
  senderId: string;
  username?: string;
  displayName?: string;
  /** Optional — provided by Instagram Messaging User Profile API only when available & consented. */
  followerCount?: number | null;
  /** Optional — whether the sender follows the connected professional account. */
  isUserFollowBusiness?: boolean | null;
  /** Optional — whether the connected professional account follows the sender. */
  isBusinessFollowUser?: boolean | null;
  /** Optional — whether the sender has a verified badge. */
  isVerifiedUser?: boolean | null;
  /** Number of prior stored messages from this sender before this message. */
  priorMessageCount: number;
  /** Number of messages received from this sender in the last 10 minutes (including current). */
  recentBurstCount10m?: number;
}

export interface InstagramThreatAnalysisInput {
  text: string;
  attachments?: InstagramAttachmentMeta[];
  sender: InstagramSenderProfileSignals;
  /** User-configured or previously stored trust override ('trusted' | 'muted' | 'unknown' | null). */
  storedTrust?: InstagramSenderTrustLevel | null;
  /** User-configurable sensitivity ('normal' | 'strict'). Defaults to 'normal'. */
  sensitivity?: InstagramSensitivity;
  /** Optional Google Safe Browsing matches returned from server-side URL lookup. */
  safeBrowsingMatches?: string[];
  safeBrowsingChecked?: boolean;
  /** Optional display names / usernames of existing known contacts to detect impersonation. */
  knownContactNames?: string[];
}

export interface InstagramThreatResult {
  riskLevel: InstagramRiskLevel;
  riskScore: number;
  riskLabel: string;
  trustLevel: InstagramSenderTrustLevel;
  reasons: string[];
  senderSignals: string[];
  contentSignals: string[];
  safeBrowsingChecked: boolean;
  safeBrowsingMatches: string[];
  extractedLinks: ExtractedEmailLink[];
  isSensitiveSextortion: boolean;
  recommendedActions: string[];
  disclaimer: 'Heuristic check, not an antivirus.';
}

const SHORTENER_HOSTS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'cutt.ly',
  'rb.gy',
  'rebrand.ly',
  'tiny.cc',
  'shorturl.at',
  'lnkd.in',
  's.id',
]);

const DANGEROUS_EXT_RE = /\.(exe|msi|apk|bat|cmd|scr|js|jse|vbs|vbe|ps1|hta|jar|com|pif|reg|lnk|iso|img|dmg|pkg|sh)(\?|$)/i;
const MACRO_EXT_RE = /\.(docm|xlsm|pptm|dotm|xltm)(\?|$)/i;
const ARCHIVE_EXT_RE = /\.(zip|rar|7z|tar|gz|tgz|cab)(\?|$)/i;
const DOUBLE_EXT_RE = /\.(pdf|doc|docx|jpg|jpeg|png|mp4|mov|txt)\.(exe|scr|bat|cmd|js|vbs|ps1|apk|zip|hta)(\?|$)/i;

const SPOOF_BRAND_WORDS = [
  'instagram',
  'instagrarn',
  'lnstagram',
  'meta',
  'facebook',
  'copyright',
  'helpdesk',
  'helpcenter',
  'support',
  'official',
  'verified',
  'security',
  'moderator',
  'admin',
  'bank',
  'paypal',
  'fedex',
  'dhl',
  'ups',
  'usps',
  'delivery',
];

const FAKE_SUPPORT_PATTERNS: Array<{ re: RegExp; reason: string; weight: number }> = [
  {
    re: /\b(account|profile)\s+(will be|is scheduled to be|has been)?\s*(permanently\s+)?(deleted|disabled|suspended|deactivated|banned|removed|locked)\b/i,
    reason: 'Threatens account deletion, suspension, or disabling (common fake Instagram support scam).',
    weight: 40,
  },
  {
    re: /\b(copyright\s+(violation|infringement|strike|claim|notice)|intellectual\s+property\s+violation)\b/i,
    reason: 'Claims a copyright or policy violation (common phishing lure).',
    weight: 38,
  },
  {
    re: /\b(verify\s+(your\s+)?(blue\s+)?badge|blue\s+badge\s+verification|get\s+verified\s+badge|meta\s+verified\s+appeal)\b/i,
    reason: 'Offers or demands blue-badge verification via DM.',
    weight: 34,
  },
  {
    re: /\b(community\s+guidelines\s+violation|appeal\s+(form|link|here)|confirm\s+(your\s+)?account\s+within\s+\d+\s*(hours?|hrs?))\b/i,
    reason: 'Pressures you to appeal or confirm your account within a short deadline.',
    weight: 36,
  },
  {
    re: /\b(instagram\s+(support|help|security|team|copyright)|meta\s+(support|security|compliance))\b/i,
    reason: 'Impersonates Instagram or Meta support inside a direct message.',
    weight: 35,
  },
];

const CREDENTIAL_OTP_PATTERNS: Array<{ re: RegExp; reason: string; weight: number }> = [
  {
    re: /\b(otp|one[- ]?time\s+(code|password|pin)|2fa\s+code|6[- ]?digit\s+(code|pin)|verification\s+code|login\s+code|security\s+code|sms\s+code)\b/i,
    reason: 'Asks for an OTP, 2FA, or verification login code.',
    weight: 50,
  },
  {
    re: /\b(send\s+me\s+(your\s+)?(password|passcode|pin|code|login)|share\s+(your\s+)?(password|recovery\s+link|reset\s+link))\b/i,
    reason: 'Requests your password, login, or account recovery link.',
    weight: 52,
  },
  {
    re: /\b(recovery\s+link|password\s+reset\s+link|screenshot\s+(the|your)\s+link|forward\s+(the|that)\s+link)\b/i,
    reason: 'Asks you to share or forward an account recovery/reset link.',
    weight: 48,
  },
  {
    re: /\b(gift\s*card|steam\s+card|apple\s+card|itunes\s+card|google\s+play\s+card|credit\s+card\s+number|cvv|bank\s+account\s+details|wire\s+transfer)\b/i,
    reason: 'Asks for gift cards, card details, or financial payment info.',
    weight: 42,
  },
  {
    re: /\b(do\s+not\s+tell\s+anyone|don'?t\s+tell\s+anyone|keep\s+this\s+(a\s+)?secret|don'?t\s+show\s+anyone)\b/i,
    reason: 'Uses secrecy pressure ("do not tell anyone").',
    weight: 26,
  },
];

const SEXTORTION_BLACKMAIL_PATTERNS: Array<{ re: RegExp; reason: string; weight: number }> = [
  {
    re: /\b(leak|expose|share|send|post)\b.{0,50}\b(private\s+(photos?|pics?|videos?|images?)|nudes?|intimate|explicit)\b/i,
    reason: 'Contains blackmail or threat to expose private photos/videos.',
    weight: 70,
  },
  {
    re: /\b(private\s+(photos?|pics?|videos?)|nudes?|compromising\s+(photos?|videos?))\b.{0,60}\b(followers?|family|friends?|contacts?|pay|money|crypto|gift\s*card|ruin)\b/i,
    reason: 'Threatens to send private media to followers or family unless paid.',
    weight: 75,
  },
  {
    re: /\b(pay\s+\$?\d+|send\s+\$?\d+|transfer\s+money|pay\s+in\s+(crypto|bitcoin|gift\s*cards?))\b.{0,60}\b(or\s+i\s+will|otherwise\s+i|followers?|family|leak|expose|destroy\s+your)\b/i,
    reason: 'Extortion demand pressuring payment under threat of harm or exposure.',
    weight: 72,
  },
  {
    re: /\b(i\s+recorded\s+you|i\s+have\s+screenshots\s+of\s+you|i\s+will\s+ruin\s+your\s+life|send\s+them\s+to\s+all\s+your\s+followers)\b/i,
    reason: 'Coercive blackmail or harassment threat detected.',
    weight: 68,
  },
];

const SCAM_LURE_PATTERNS: Array<{ re: RegExp; reason: string; weight: number }> = [
  {
    re: /\b(you\s+(have\s+)?won|giveaway\s+winner|claim\s+your\s+prize|cash\s+prize|lottery\s+winner|selected\s+as\s+a\s+winner)\b/i,
    reason: 'Claims you won a giveaway, lottery, or prize.',
    weight: 28,
  },
  {
    re: /\b(brand\s+ambassador|paid\s+collab|collaboration\s+offer|promo\s+model|pay\s+shipping\s+only|dm\s+for\s+collab)\b/i,
    reason: 'Unsolicited brand collaboration or ambassador offer.',
    weight: 22,
  },
  {
    re: /\b(double\s+your\s+money|guaranteed\s+(profit|returns?)|passive\s+income|crypto\s+(investment|signals?|trading|mining)|forex\s+(trading|mentor|signals?)|easy\s+money|earn\s+\$?\d+\s*(daily|a\s+day|per\s+hour))\b/i,
    reason: 'Promotes crypto, forex, easy-money, or guaranteed investment returns.',
    weight: 34,
  },
  {
    re: /\b(remote\s+task\s+job|like\s+and\s+earn|part[- ]?time\s+online\s+job\s+pay|work\s+from\s+phone\s+\$?\d+)\b/i,
    reason: 'Unsolicited easy-money or task-job recruitment pitch.',
    weight: 28,
  },
];

const OFF_PLATFORM_PATTERNS: Array<{ re: RegExp; reason: string; weight: number }> = [
  {
    re: /\b(message\s+me\s+on|text\s+me\s+on|contact\s+me\s+on|add\s+me\s+on|move\s+to|reach\s+me\s+on|chat\s+on)\s+(whatsapp|telegram|signal|viber|wechat)\b/i,
    reason: 'Pushes conversation off Instagram to WhatsApp, Telegram, or another app.',
    weight: 22,
  },
  {
    re: /\b(whatsapp|telegram)\s*[:\-]?\s*(\+?\d[\d\s\-]{7,15}|@[a-z0-9_]{4,})/i,
    reason: 'Shares an external WhatsApp/Telegram contact early in the conversation.',
    weight: 20,
  },
];

const URGENCY_IMPERSONATION_PATTERNS: Array<{ re: RegExp; reason: string; weight: number }> = [
  {
    re: /\b(this\s+is\s+my\s+new\s+account|my\s+old\s+account\s+(got\s+)?(hacked|locked|deleted)|lost\s+my\s+phone|need\s+a\s+huge\s+favor\s+urgently)\b/i,
    reason: 'Claims to be someone using a "new account" or urgent emergency.',
    weight: 28,
  },
  {
    re: /\b(act\s+now|urgent\s+action\s+required|within\s+\d+\s*(minutes?|hours?)|immediately\s+or|final\s+warning|last\s+chance)\b/i,
    reason: 'Uses high-pressure urgency language.',
    weight: 16,
  },
  {
    re: /\b(i\s+fell\s+in\s+love\s+with\s+you|you\s+are\s+my\s+soulmate|send\s+me\s+money\s+for\s+a\s+ticket|stuck\s+at\s+the\s+airport)\b/i,
    reason: 'Shows rapid emotional/romance pressure combined with financial urgency.',
    weight: 26,
  },
];

const URL_CREDENTIAL_KEYWORDS_RE = /(login|signin|verify|appeal|password|security|confirm|account|billing|reset|badge|copyright|support)/i;

/**
 * Pure sender trust classifier.
 * Priority: explicit user override ('trusted' | 'muted' | 'unknown') > prior interaction/follow > 'unknown'.
 */
export function classifyInstagramSenderTrust(input: {
  storedTrust?: InstagramSenderTrustLevel | null;
  priorMessageCount: number;
  isBusinessFollowUser?: boolean | null;
  isUserFollowBusiness?: boolean | null;
}): InstagramSenderTrustLevel {
  if (input.storedTrust === 'trusted') return 'trusted';
  if (input.storedTrust === 'muted') return 'muted';
  if (input.storedTrust === 'unknown') return 'unknown';

  if (input.isBusinessFollowUser === true) {
    return 'known';
  }
  if (input.priorMessageCount >= 2) {
    return 'known';
  }
  return 'unknown';
}

function normalizeHandle(s: string | undefined): string {
  return String(s || '')
    .trim()
    .toLowerCase()
    .replace(/^@+/, '');
}

function hasGlyphSwapSpoof(handle: string): boolean {
  if (!handle) return false;
  // Detect common visual lookalike swaps for Instagram/Meta/Support/PayPal
  if (/instagrarn|lnstagram|1nstagram|instagran|instagrm|rn3ta|m3ta|supp0rt|paypa1|verif1ed|off1cial/i.test(handle)) {
    return true;
  }
  // Check rn->m or 0->o / 1->l swaps normalized against core brands
  const deobfuscated = handle
    .replace(/rn/g, 'm')
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/5/g, 's');
  if (
    deobfuscated !== handle &&
    /(instagram|meta|support|official|verified|copyright|paypal|security)/.test(deobfuscated)
  ) {
    return true;
  }
  return false;
}

function isUrlShortenerHost(host: string): boolean {
  const clean = host.toLowerCase().replace(/^www\./, '');
  if (SHORTENER_HOSTS.has(clean)) return true;
  // Also recognize safe test/demo shortener hosts like bit.ly or short.invalid
  if (clean.startsWith('bit.ly') || clean.startsWith('tinyurl.')) return true;
  return false;
}

function isLookalikeDomain(host: string): boolean {
  const clean = host.toLowerCase();
  if (clean.includes('xn--')) return true;
  const legitInstagram =
    clean === 'instagram.com' ||
    clean.endsWith('.instagram.com') ||
    clean === 'meta.com' ||
    clean.endsWith('.meta.com') ||
    clean === 'facebook.com' ||
    clean.endsWith('.facebook.com');
  if (legitInstagram) return false;
  if (
    /(instagram|instagrarn|lnstagram|meta-?support|meta-?verify|fb-?appeal|blue-?badge|copyright-?appeal)/i.test(
      clean
    )
  ) {
    return true;
  }
  return false;
}

function extractPlainLinks(text: string): ExtractedEmailLink[] {
  // Reuse Gmail analyzer's extractLinksFromEmail (handles http/https/href/shortener/IP/punycode)
  const fromShared = extractLinksFromEmail(text, '');
  const seen = new Set(fromShared.map((l) => l.href.toLowerCase()));
  const extras: ExtractedEmailLink[] = [...fromShared];

  // Also catch bare shortener links without protocol (e.g., "bit.ly/abc123")
  const bareRe = /\b((?:bit\.ly|tinyurl\.com|t\.co|cutt\.ly|rb\.gy|rebrand\.ly)\/[a-zA-Z0-9._~:/?#[\]@!$&'()*+,;=-]+)/gi;
  let m: RegExpExecArray | null;
  while ((m = bareRe.exec(text)) !== null) {
    const raw = m[1].replace(/[.,!?;:)\]]+$/, '');
    const href = `https://${raw}`;
    if (seen.has(href.toLowerCase())) continue;
    seen.add(href.toLowerCase());
    try {
      const parsed = new URL(href);
      extras.push({
        displayText: raw,
        href,
        domain: parsed.hostname.toLowerCase(),
        isShortener: true,
        isRawIp: false,
        isPunycode: false,
        isMismatched: false,
        isObfuscated: false,
        hasCredentialKeywords: URL_CREDENTIAL_KEYWORDS_RE.test(href),
        flags: ['shortener'],
      });
    } catch {
      // ignore invalid
    }
  }

  return extras;
}

/**
 * Redacts sensitive tokens, OTP codes, passwords, recovery links, and phone numbers
 * before the user optionally sends a message to the AI Assistant.
 */
export function redactInstagramMessageForAi(text: string): string {
  let out: string = redactEmailForAiAnalysis(String(text || '')).redactedText;
  // Redact phone numbers (international and local 9-15 digits with separators)
  out = out.replace(/(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?){2,4}\d{3,4}/g, (match: string) => {
    const digitsOnly = match.replace(/\D/g, '');
    return digitsOnly.length >= 8 && digitsOnly.length <= 15 ? '[REDACTED-PHONE]' : match;
  });
  // Redact standalone 4-8 digit OTP/verification codes near code keywords
  out = out.replace(
    /\b(otp|code|pin|2fa|verification|passcode)\b([^0-9\n]{0,18})\b(\d{4,8})\b/gi,
    '$1$2[REDACTED-CODE]'
  );
  // Redact explicit password assignments
  out = out.replace(/\b(password|passcode|pwd)\s*[:=is]+\s*\S+/gi, '$1: [REDACTED-PASSWORD]');
  // Redact query tokens in URLs
  out = out.replace(/([?&](?:token|code|key|sig|auth|session)=)[^&\s]+/gi, '$1[REDACTED]');
  return out;
}

/**
 * Produces a safe alert preview string. Never exposes sensitive sextortion/harassment text in alerts.
 */
export function buildSafeInstagramAlertPreview(
  text: string,
  isSensitiveSextortion: boolean,
  attachmentCount = 0
): string {
  if (isSensitiveSextortion) {
    return 'Sensitive high-risk message detected from an unknown sender. Open in Instagram Inbox to review safely.';
  }
  const cleaned = String(text || '').replace(/\s+/g, ' ').trim();
  if (!cleaned) {
    return attachmentCount > 0
      ? `[${attachmentCount} attachment${attachmentCount === 1 ? '' : 's'} — preview hidden for safety]`
      : '[New Instagram message]';
  }
  return cleaned.length > 140 ? `${cleaned.slice(0, 137)}...` : cleaned;
}

/**
 * Main Instagram unknown-sender & content threat analyzer.
 * Combines sender-risk signals, Instagram content patterns, attachment metadata checks,
 * and optional server-side Google Safe Browsing matches.
 */
export function analyzeInstagramMessageThreat(
  input: InstagramThreatAnalysisInput
): InstagramThreatResult {
  const sensitivity: InstagramSensitivity = input.sensitivity === 'strict' ? 'strict' : 'normal';
  const text = String(input.text || '');
  const attachments = Array.isArray(input.attachments) ? input.attachments : [];
  const safeBrowsingMatches = Array.isArray(input.safeBrowsingMatches)
    ? input.safeBrowsingMatches.filter(Boolean)
    : [];
  const safeBrowsingChecked = Boolean(input.safeBrowsingChecked);

  const trustLevel = classifyInstagramSenderTrust({
    storedTrust: input.storedTrust,
    priorMessageCount: input.sender.priorMessageCount,
    isBusinessFollowUser: input.sender.isBusinessFollowUser,
    isUserFollowBusiness: input.sender.isUserFollowBusiness,
  });

  const isUnknown = trustLevel === 'unknown';
  const isTrusted = trustLevel === 'trusted';

  const senderSignals: string[] = [];
  const contentSignals: string[] = [];
  let score = 0;

  // Flags that enforce minimum risk floors required by the safety policy
  let hasLink = false;
  let hasCredentialOrOtpRequest = false;
  let hasFakeSupportPattern = false;
  let isSensitiveSextortion = false;
  let hasMaliciousSafeBrowsing = safeBrowsingMatches.length > 0;
  let hasDangerousAttachment = false;

  // --- 1. Extract and analyze links ---
  const extractedLinks = extractPlainLinks(text);
  hasLink = extractedLinks.length > 0;

  if (hasLink) {
    for (const link of extractedLinks) {
      const host = String(link.domain || '').toLowerCase();
      if (link.isShortener || (host && isUrlShortenerHost(host))) {
        contentSignals.push(`Contains a shortened link (${host || link.href}) that hides its real destination.`);
        score += 24;
      }
      if (link.isRawIp) {
        contentSignals.push(`Link points directly to a raw IP address (${host || link.href}).`);
        score += 32;
      }
      if (link.isPunycode || (host && isLookalikeDomain(host))) {
        contentSignals.push(`Link uses a suspicious or lookalike domain (${host || link.href}).`);
        score += 38;
        hasFakeSupportPattern = hasFakeSupportPattern || /(instagram|instagrarn|lnstagram|meta|badge|copyright)/i.test(host);
      }
      if (link.isMismatched) {
        contentSignals.push(`Link text does not match its real destination (${host || link.href}).`);
        score += 32;
      }
      if (link.isObfuscated || link.href.length > 115) {
        contentSignals.push('Contains an unusually long or obfuscated URL.');
        score += 12;
      }
      if (link.hasCredentialKeywords || URL_CREDENTIAL_KEYWORDS_RE.test(link.href)) {
        contentSignals.push(`Link path mentions account verification or login (${host || link.href}).`);
        score += 18;
      }
    }
  }

  // --- 2. Sender-risk signals (silently skip unavailable Instagram Profile API fields) ---
  const handle = normalizeHandle(input.sender.username);
  const displayName = String(input.sender.displayName || '').trim();
  const displayLower = displayName.toLowerCase();

  if (isUnknown && input.sender.priorMessageCount === 0) {
    if (hasLink) {
      senderSignals.push('First-ever message from an unknown sender containing a link.');
      score += 28;
    } else if (sensitivity === 'strict') {
      senderSignals.push('First-ever message from an unknown sender (Strict mode).');
      score += 8;
    }
  }

  // Follow relationship (only evaluate when Instagram API actually returned boolean fields)
  if (
    input.sender.isUserFollowBusiness === false &&
    input.sender.isBusinessFollowUser === false
  ) {
    senderSignals.push('Neither account follows the other.');
    score += isUnknown ? 12 : 4;
  } else if (input.sender.isUserFollowBusiness === false && isUnknown) {
    senderSignals.push('Sender does not follow your Instagram account.');
    score += 8;
  }

  // Very low or zero follower count (only when field is available as a number)
  if (typeof input.sender.followerCount === 'number' && Number.isFinite(input.sender.followerCount)) {
    if (input.sender.followerCount <= 5 && isUnknown) {
      senderSignals.push(`Sender has very few followers (${input.sender.followerCount}).`);
      score += 14;
    } else if (input.sender.followerCount <= 25 && isUnknown && hasLink) {
      senderSignals.push(`Low follower count (${input.sender.followerCount}) combined with a link.`);
      score += 10;
    }
  }

  // Username patterns: many random digits, glyph swaps, excessive underscores/dots
  if (handle) {
    const digitCount = (handle.match(/\d/g) || []).length;
    const underscoreOrDotCount = (handle.match(/[_.]/g) || []).length;
    if (/\d{4,}/.test(handle) || (handle.length >= 6 && digitCount / handle.length >= 0.4)) {
      senderSignals.push(`Username (@${handle}) contains many random-looking digits.`);
      score += 10;
    }
    if (underscoreOrDotCount >= 3) {
      senderSignals.push(`Username (@${handle}) has excessive underscores or dots.`);
      score += 8;
    }
    if (hasGlyphSwapSpoof(handle)) {
      senderSignals.push(`Username (@${handle}) uses lookalike character swaps to mimic a brand or support account.`);
      score += 36;
      hasFakeSupportPattern = true;
    }
  }

  // Display-name / username spoofing (Instagram/Meta support, "official", "verified", banks, etc.)
  const combinedIdentity = `${handle} ${displayLower}`.trim();
  const isVerified = input.sender.isVerifiedUser === true;
  if (!isVerified && combinedIdentity) {
    const matchedBrand = SPOOF_BRAND_WORDS.find((w) => combinedIdentity.includes(w));
    if (matchedBrand && isUnknown) {
      senderSignals.push(
        `Unverified sender identity references "${matchedBrand}" (common impersonation pattern).`
      );
      score += matchedBrand === 'instagram' || matchedBrand === 'instagrarn' || matchedBrand === 'meta' || matchedBrand === 'copyright' || matchedBrand === 'support'
        ? 32
        : 20;
      if (['instagram', 'instagrarn', 'lnstagram', 'meta', 'copyright', 'support', 'helpdesk', 'helpcenter'].includes(matchedBrand)) {
        hasFakeSupportPattern = true;
      }
    }
  }

  // Impersonating a known contact name from a new/unknown sender ID
  if (isUnknown && displayLower && Array.isArray(input.knownContactNames)) {
    const matchedContact = input.knownContactNames.find(
      (n) => n && n.trim().toLowerCase() === displayLower
    );
    if (matchedContact) {
      senderSignals.push(
        `Unknown sender uses the same display name ("${displayName}") as a known contact.`
      );
      score += 30;
    }
  }

  // Burst rate from new/unknown sender
  if (
    isUnknown &&
    typeof input.sender.recentBurstCount10m === 'number' &&
    input.sender.recentBurstCount10m >= 4
  ) {
    senderSignals.push(
      `Rapid burst of ${input.sender.recentBurstCount10m} messages in a short time from a new sender.`
    );
    score += 16;
  }

  // --- 3. Content patterns (Instagram-specific scams, phishing, OTP, sextortion) ---
  for (const rule of SEXTORTION_BLACKMAIL_PATTERNS) {
    if (rule.re.test(text)) {
      contentSignals.push(rule.reason);
      score += rule.weight;
      isSensitiveSextortion = true;
    }
  }

  for (const rule of FAKE_SUPPORT_PATTERNS) {
    if (rule.re.test(text)) {
      contentSignals.push(rule.reason);
      score += rule.weight;
      hasFakeSupportPattern = true;
    }
  }

  for (const rule of CREDENTIAL_OTP_PATTERNS) {
    if (rule.re.test(text)) {
      contentSignals.push(rule.reason);
      score += rule.weight;
      hasCredentialOrOtpRequest = true;
    }
  }

  for (const rule of SCAM_LURE_PATTERNS) {
    if (rule.re.test(text)) {
      contentSignals.push(rule.reason);
      score += rule.weight;
    }
  }

  for (const rule of OFF_PLATFORM_PATTERNS) {
    if (rule.re.test(text) && (isUnknown || sensitivity === 'strict')) {
      contentSignals.push(rule.reason);
      score += rule.weight;
    }
  }

  for (const rule of URGENCY_IMPERSONATION_PATTERNS) {
    if (rule.re.test(text)) {
      contentSignals.push(rule.reason);
      score += rule.weight;
    }
  }

  // --- 4. Attachment metadata-only inspection (never fetches bytes) ---
  for (const att of attachments) {
    const typeLower = String(att.type || '').toLowerCase();
    const nameStr = String(att.name || '');
    const hostStr = String(att.urlHost || '');

    if (DOUBLE_EXT_RE.test(nameStr)) {
      contentSignals.push(`Attachment "${nameStr}" uses a disguised double file extension.`);
      score += 48;
      hasDangerousAttachment = true;
    } else if (DANGEROUS_EXT_RE.test(nameStr)) {
      contentSignals.push(`Attachment "${nameStr}" is an executable or script file type.`);
      score += 46;
      hasDangerousAttachment = true;
    } else if (MACRO_EXT_RE.test(nameStr)) {
      contentSignals.push(`Attachment "${nameStr}" is a macro-enabled document.`);
      score += 32;
      hasDangerousAttachment = true;
    } else if (ARCHIVE_EXT_RE.test(nameStr) && isUnknown) {
      contentSignals.push(`Unknown sender sent a compressed archive ("${nameStr}").`);
      score += 24;
    } else if (typeLower === 'file' && isUnknown) {
      contentSignals.push('Unknown sender sent a file attachment (preview and download disabled by default).');
      score += 18;
    }

    if (hostStr && isLookalikeDomain(hostStr)) {
      contentSignals.push(`Attachment host (${hostStr}) looks suspicious.`);
      score += 24;
    }
  }

  // --- 5. Server-side Google Safe Browsing matches ---
  if (hasMaliciousSafeBrowsing) {
    contentSignals.push(
      `Google Safe Browsing flagged ${safeBrowsingMatches.length} link(s) as malicious or phishing.`
    );
    score += 75;
  }

  // --- 6. Sensitivity & Trust adjustments ---
  if (sensitivity === 'strict' && isUnknown && (senderSignals.length > 0 || contentSignals.length > 0)) {
    score += 12;
  }

  // Reduce mild noise for Trusted / Known senders UNLESS severe indicators exist
  const hasSevereIndicator =
    isSensitiveSextortion ||
    hasMaliciousSafeBrowsing ||
    hasDangerousAttachment ||
    (hasCredentialOrOtpRequest && score >= 45) ||
    hasFakeSupportPattern;

  if ((isTrusted || trustLevel === 'known') && !hasSevereIndicator) {
    score = Math.max(0, Math.round(score * 0.45));
  }

  // Deduplicate reasons
  const uniqueSenderSignals = Array.from(new Set(senderSignals));
  const uniqueContentSignals = Array.from(new Set(contentSignals));
  const reasons = [...uniqueContentSignals, ...uniqueSenderSignals];

  // --- 7. Compute final Risk Level with strict policy floors ---
  const highThreshold = sensitivity === 'strict' ? 52 : 62;
  const mediumThreshold = sensitivity === 'strict' ? 24 : 32;
  const lowThreshold = sensitivity === 'strict' ? 12 : 16;

  let riskLevel: InstagramRiskLevel = 'NO_WARNING_SIGNS';
  if (score >= highThreshold) {
    riskLevel = 'HIGH';
  } else if (score >= mediumThreshold) {
    riskLevel = 'MEDIUM';
  } else if (score >= lowThreshold && reasons.length > 0) {
    riskLevel = 'LOW';
  }

  // Hard policy floors:
  // 1) Unknown sender + ANY link => at least MEDIUM
  if (isUnknown && hasLink && (riskLevel === 'NO_WARNING_SIGNS' || riskLevel === 'LOW')) {
    riskLevel = 'MEDIUM';
    score = Math.max(score, 38);
  }
  // 2) Unknown sender + credential/OTP request, fake-support pattern, sextortion, dangerous attachment, or Safe Browsing hit => HIGH
  if (
    (isUnknown && (hasCredentialOrOtpRequest || hasFakeSupportPattern || hasDangerousAttachment)) ||
    isSensitiveSextortion ||
    hasMaliciousSafeBrowsing
  ) {
    riskLevel = 'HIGH';
    score = Math.max(score, 78);
  }

  const clampedScore = Math.max(0, Math.min(100, Math.round(score)));

  const riskLabel =
    riskLevel === 'HIGH'
      ? 'High Risk · Suspicious'
      : riskLevel === 'MEDIUM'
      ? 'Medium Risk · Caution'
      : riskLevel === 'LOW'
      ? 'Low Risk'
      : 'No warning signs found';

  // --- 8. Calm, actionable guidance ("What you can do") ---
  const recommendedActions: string[] = [];
  if (isSensitiveSextortion) {
    recommendedActions.push(
      'Do not pay money, send gift cards, or send crypto — paying rarely stops extortion.'
    );
    recommendedActions.push('Do not reply or engage with the sender.');
    recommendedActions.push(
      'Save screenshots of the message and profile username as evidence before blocking.'
    );
    recommendedActions.push(
      'Open Instagram directly to block and report the account (AegisNotify is read-only and never modifies Instagram).'
    );
    recommendedActions.push(
      'If you feel threatened, talk to someone you trust and consider support resources such as StopNCII.org (to help prevent intimate image sharing) or your local cybercrime helpline.'
    );
  } else if (riskLevel === 'HIGH') {
    recommendedActions.push('Do not click links, download files, or reply to this message.');
    recommendedActions.push(
      'Never share 6-digit OTP codes, passwords, or account recovery links — Instagram will never ask for them in a DM.'
    );
    recommendedActions.push(
      'Check your account status directly inside the official Instagram app (Settings → Account Status) instead of using links in messages.'
    );
    recommendedActions.push(
      'You can mute this sender in AegisNotify, or open Instagram to block/report them.'
    );
  } else if (riskLevel === 'MEDIUM') {
    recommendedActions.push(
      'Verify who sent this message before clicking any link or sharing personal details.'
    );
    recommendedActions.push(
      'If you know this person, mark them as "Trusted" in AegisNotify. If not, you can mute them here or block them inside Instagram.'
    );
  } else if (riskLevel === 'LOW') {
    recommendedActions.push(
      'Stay cautious with unexpected requests from accounts you do not follow.'
    );
  } else {
    recommendedActions.push(
      'No warning signs were detected by our automated checks. Still stay careful with unexpected links or requests for codes.'
    );
  }

  return {
    riskLevel,
    riskScore: clampedScore,
    riskLabel,
    trustLevel,
    reasons,
    senderSignals: uniqueSenderSignals,
    contentSignals: uniqueContentSignals,
    safeBrowsingChecked,
    safeBrowsingMatches,
    extractedLinks,
    isSensitiveSextortion,
    recommendedActions,
    disclaimer: 'Heuristic check, not an antivirus.',
  };
}
