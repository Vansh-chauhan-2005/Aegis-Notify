/**
 * Privacy-first signup & encryption passphrase validation helpers.
 * Pure browser + Node compatible (no Node-only imports).
 */

export type AgeRangeBucket =
  | 'under_13'
  | '13_17'
  | '18_24'
  | '25_34'
  | '35_44'
  | '45_54'
  | '55_64'
  | '65_plus';

export interface NameValidationResult {
  valid: boolean;
  trimmed: string;
  error?: string;
}

export interface AgeEvaluationResult {
  valid: boolean;
  blockedUnder13: boolean;
  isMinor: boolean;
  ageRange: AgeRangeBucket | null;
  parentalConsentNote: string | null;
  error?: string;
}

export interface PassphraseStrengthResult {
  valid: boolean;
  score: 0 | 1 | 2 | 3 | 4;
  label: 'Too Weak' | 'Weak' | 'Fair' | 'Strong' | 'Very Strong';
  wordCount: number;
  feedback: string[];
}

const COMMON_WEAK_PHRASES = new Set([
  'password1234',
  'password12345',
  '123456789012',
  'qwertyuiop12',
  'letmein12345',
  'aegisnotify1',
  'mysecretkey1',
  'correcthorsebatterystaple',
  'iloveyou1234',
  'administrator1',
  'welcome12345',
  'changeme1234',
]);

// 128 clear, distinct, easy-to-type English words for cryptographic passphrase generation
const PASSPHRASE_WORDLIST: readonly string[] = [
  'amber', 'anchor', 'apricot', 'atlas', 'autumn', 'bamboo', 'beacon', 'breeze',
  'bridge', 'canyon', 'cedar', 'cinder', 'cobalt', 'comet', 'compass', 'copper',
  'coral', 'crater', 'crimson', 'crystal', 'cypress', 'dawn', 'delta', 'dune',
  'eclipse', 'ember', 'emerald', 'falcon', 'fennel', 'fjord', 'flint', 'forest',
  'fossil', 'frost', 'galaxy', 'garden', 'garnet', 'geyser', 'glacier', 'granite',
  'harbor', 'harvest', 'hazel', 'horizon', 'indigo', 'island', 'ivory', 'jasper',
  'juniper', 'kestrel', 'lagoon', 'lantern', 'laurel', 'linen', 'lotus', 'lunar',
  'maple', 'marble', 'meadow', 'mercury', 'meteor', 'mint', 'mist', 'monarch',
  'moss', 'nectar', 'nebula', 'north', 'nutmeg', 'oasis', 'obsidian', 'ocean',
  'olive', 'onyx', 'opal', 'orchard', 'osprey', 'otter', 'pebble', 'pepper',
  'phoenix', 'pine', 'planet', 'plover', 'poplar', 'prairie', 'prism', 'quartz',
  'quiver', 'rain', 'raven', 'redwood', 'reef', 'ridge', 'river', 'robin',
  'saffron', 'sage', 'sandal', 'sapphire', 'sequoia', 'shadow', 'sierra', 'silver',
  'skylark', 'slate', 'solstice', 'spruce', 'starlight', 'summit', 'sunrise', 'thistle',
  'timber', 'topaz', 'tundra', 'valley', 'velvet', 'verbena', 'violet', 'voyager',
  'walnut', 'waterfall', 'willow', 'winter', 'wren', 'zephyr', 'zenith', 'zircon',
];

/**
 * Validates full name: 2-60 chars trimmed, letters (Unicode), spaces, hyphens, apostrophes.
 */
export function validateFullName(raw: string): NameValidationResult {
  const trimmed = String(raw || '')
    .replace(/\s+/g, ' ')
    .trim();
  if (trimmed.length < 2) {
    return { valid: false, trimmed, error: 'Full name must be at least 2 characters.' };
  }
  if (trimmed.length > 60) {
    return { valid: false, trimmed, error: 'Full name must be 60 characters or fewer.' };
  }
  if (!/^[\p{L}][\p{L}\s'-]*[\p{L}]$/u.test(trimmed)) {
    return {
      valid: false,
      trimmed,
      error: 'Full name may only contain letters, spaces, hyphens, and apostrophes.',
    };
  }
  return { valid: true, trimmed };
}

/**
 * Privacy-friendlier age check: accepts numeric age (e.g. 21) and stores ONLY an age range bucket,
 * never an exact date of birth. Blocks under 13 and flags 13-17 with a parental consent note.
 */
export function evaluateAgePrivacy(rawAge: string | number): AgeEvaluationResult {
  const str = String(rawAge ?? '').trim();
  if (!str) {
    return {
      valid: false,
      blockedUnder13: false,
      isMinor: false,
      ageRange: null,
      parentalConsentNote: null,
      error: 'Please enter your age.',
    };
  }
  if (!/^\d{1,3}$/.test(str)) {
    return {
      valid: false,
      blockedUnder13: false,
      isMinor: false,
      ageRange: null,
      parentalConsentNote: null,
      error: 'Please enter a valid whole number for your age.',
    };
  }
  const age = Number.parseInt(str, 10);
  if (!Number.isFinite(age) || age < 1 || age > 120) {
    return {
      valid: false,
      blockedUnder13: false,
      isMinor: false,
      ageRange: null,
      parentalConsentNote: null,
      error: 'Please enter a realistic age between 1 and 120.',
    };
  }

  if (age < 13) {
    return {
      valid: false,
      blockedUnder13: true,
      isMinor: true,
      ageRange: 'under_13',
      parentalConsentNote: null,
      error:
        'You must be at least 13 years old to create an AegisNotify account. Ask a parent or guardian if you need help.',
    };
  }

  if (age <= 17) {
    return {
      valid: true,
      blockedUnder13: false,
      isMinor: true,
      ageRange: '13_17',
      parentalConsentNote:
        'Ages 13–17: Please make sure a parent or legal guardian has reviewed and approved your use of AegisNotify before continuing.',
    };
  }

  let ageRange: AgeRangeBucket = '65_plus';
  if (age <= 24) ageRange = '18_24';
  else if (age <= 34) ageRange = '25_34';
  else if (age <= 44) ageRange = '35_44';
  else if (age <= 54) ageRange = '45_54';
  else if (age <= 64) ageRange = '55_64';

  return {
    valid: true,
    blockedUnder13: false,
    isMinor: false,
    ageRange,
    parentalConsentNote: null,
  };
}

/**
 * Validates the separate encryption passphrase:
 * - Must NOT match the login password
 * - Must be at least 12 characters OR a 5-word passphrase (each word >= 2 chars)
 * - Rejects common phrases and low-variety strings
 */
export function validateEncryptionPassphrase(
  passphrase: string,
  loginPassword?: string
): PassphraseStrengthResult {
  const raw = String(passphrase || '');
  const trimmed = raw.trim();
  const words = trimmed
    .split(/[\s\-_]+/)
    .map((w) => w.trim())
    .filter((w) => w.length >= 2);
  const uniqueWords = new Set(words.map((w) => w.toLowerCase()));
  const isFiveWordPhrase = words.length >= 5 && uniqueWords.size >= 4;
  const feedback: string[] = [];

  if (loginPassword && raw && raw === loginPassword) {
    feedback.push('Encryption passphrase must be different from your login password.');
  }

  const normalizedCompact = trimmed.toLowerCase().replace(/[\s\-_]+/g, '');
  if (COMMON_WEAK_PHRASES.has(normalizedCompact)) {
    feedback.push('This passphrase is too common. Pick a unique phrase or use the generator.');
  }

  if (raw.length < 12 && !isFiveWordPhrase) {
    feedback.push('Use at least 12 characters or a 5-word passphrase.');
  }

  const hasUpper = /[A-Z]/.test(raw);
  const hasLower = /[a-z]/.test(raw);
  const hasDigit = /\d/.test(raw);
  const hasSymbol = /[^A-Za-z0-9\s]/.test(raw);
  const charClasses = [hasUpper, hasLower, hasDigit, hasSymbol].filter(Boolean).length;

  if (!isFiveWordPhrase && raw.length >= 12 && charClasses < 3) {
    feedback.push('Add uppercase, lowercase, numbers, or symbols — or use 5 random words.');
  }

  let score: 0 | 1 | 2 | 3 | 4 = 0;
  if (raw.length >= 8) score = 1;
  if (raw.length >= 12 || words.length >= 4) score = 2;
  if ((raw.length >= 12 && charClasses >= 3) || isFiveWordPhrase) score = 3;
  if (
    ((raw.length >= 16 && charClasses >= 3) || (isFiveWordPhrase && raw.length >= 24)) &&
    feedback.length === 0
  ) {
    score = 4;
  }

  const valid = feedback.length === 0 && (isFiveWordPhrase || (raw.length >= 12 && charClasses >= 3));
  const labels: Record<0 | 1 | 2 | 3 | 4, PassphraseStrengthResult['label']> = {
    0: 'Too Weak',
    1: 'Weak',
    2: 'Fair',
    3: 'Strong',
    4: 'Very Strong',
  };

  return {
    valid,
    score: valid ? (score < 3 ? 3 : score) : Math.min(score, 2) as 0 | 1 | 2,
    label: labels[valid ? (score < 3 ? 3 : score) : (Math.min(score, 2) as 0 | 1 | 2)],
    wordCount: words.length,
    feedback,
  };
}

/**
 * Generates a cryptographically strong multi-word passphrase using crypto.getRandomValues
 * with unbiased rejection sampling.
 */
export function generateCryptographicPassphrase(wordCount = 5): string {
  const count = Math.max(5, Math.min(8, Math.floor(wordCount)));
  const n = PASSPHRASE_WORDLIST.length; // 128 (power of two -> exact bitmask, zero modulo bias)
  const cryptoApi = globalThis.crypto;
  if (!cryptoApi || typeof cryptoApi.getRandomValues !== 'function') {
    throw new Error('Secure WebCrypto randomness is unavailable in this environment.');
  }
  const chosen: string[] = [];
  const used = new Set<number>();
  const bytes = new Uint8Array(count * 3);
  while (chosen.length < count) {
    cryptoApi.getRandomValues(bytes);
    for (let i = 0; i < bytes.length && chosen.length < count; i++) {
      const idx = bytes[i] & (n - 1);
      if (!used.has(idx)) {
        used.add(idx);
        chosen.push(PASSPHRASE_WORDLIST[idx]);
      }
    }
  }
  // Zero temporary random buffer after generating the words
  bytes.fill(0);
  return chosen.join('-');
}

/**
 * Builds a plain-text recovery sheet strictly in browser memory for optional one-time download.
 * Never uploaded to any server.
 */
export function buildRecoverySheetText(params: {
  email: string;
  fullName?: string;
  passphrase: string;
  createdAtIso?: string;
}): string {
  const dateStr = params.createdAtIso || new Date().toISOString();
  return [
    '============================================================',
    '  AEGISNOTIFY ENGINE — PRIVATE ENCRYPTION RECOVERY SHEET',
    '============================================================',
    '',
    `Account Email: ${params.email}`,
    ...(params.fullName ? [`Account Name:  ${params.fullName}`] : []),
    `Created (UTC): ${dateStr}`,
    '',
    'ENCRYPTION PASSPHRASE (KEEP OFFLINE & PRIVATE):',
    `  ${params.passphrase}`,
    '',
    'IMPORTANT SECURITY WARNING:',
    '- AegisNotify NEVER receives or stores this passphrase.',
    '- Your Ed25519 signing key and ECDH encryption key are',
    '  encrypted locally in your browser using PBKDF2-HMAC-SHA256',
    '  (600,000 iterations) + AES-256-GCM.',
    '- If you lose this passphrase, it can NEVER be recovered and',
    '  older encrypted messages will become permanently unreadable.',
    '- Store this sheet in a password manager or printed safe place,',
    '  then delete the downloaded file from your Downloads folder.',
    '============================================================',
    '',
  ].join('\n');
}
