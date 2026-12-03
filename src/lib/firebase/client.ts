import { initializeApp, getApps, getApp, type FirebaseApp } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  EmailAuthProvider,
  signInWithPopup,
  signInWithRedirect,
  getRedirectResult,
  signOut,
  onAuthStateChanged,
  linkWithPopup,
  linkWithCredential,
  unlink,
  reauthenticateWithCredential,
  reauthenticateWithPopup,
  updateEmail,
  deleteUser,
  createUserWithEmailAndPassword,
  signInWithEmailAndPassword,
  sendEmailVerification,
  sendPasswordResetEmail,
  type User,
  type UserCredential,
} from 'firebase/auth';
import {
  getFirestore,
  doc,
  getDoc,
  setDoc,
  deleteDoc,
  collection,
  addDoc,
  updateDoc,
  onSnapshot,
  query,
  where,
  orderBy,
  serverTimestamp,
  type Firestore,
} from 'firebase/firestore';
import firebaseConfig from '../../../firebase-applet-config.json';
import { recordSafeDiagnostic } from '../diagnostics/safeDebugStore.js';
import type { AgeRangeBucket } from '../auth/signupValidation.js';
import {
  inspectGoogleTokenInBrowser,
  isLikelyGoogleAccessToken,
} from '../integrations/browserGmailClient.js';

// Single shared Firebase App instance (never call initializeApp twice)
const app: FirebaseApp = getApps().length > 0 ? getApp() : initializeApp(firebaseConfig);
const auth = getAuth(app);
const db: Firestore = getFirestore(app);

export const FIREBASE_CONFIG_DIAGNOSTIC = {
  projectId: firebaseConfig.projectId || '(missing)',
  authDomain: firebaseConfig.authDomain || '(missing)',
  appId: firebaseConfig.appId || '(missing)',
  apiKeyPresent: Boolean(firebaseConfig.apiKey && firebaseConfig.apiKey.length > 10),
};

// Standard Google Auth provider for general sign-in (does NOT request Gmail scope)
const googleAuthProvider = new GoogleAuthProvider();
googleAuthProvider.setCustomParameters({ prompt: 'select_account' });

// Least-privilege Gmail read-only scope requested incrementally ONLY when user clicks "Connect Gmail"
export const GMAIL_SCOPES = ['https://www.googleapis.com/auth/gmail.readonly'] as const;

const gmailAuthProvider = new GoogleAuthProvider();
for (const scope of GMAIL_SCOPES) {
  gmailAuthProvider.addScope(scope);
}
gmailAuthProvider.setCustomParameters({ prompt: 'consent select_account' });

// Memory + tab-sessionStorage ONLY OAuth access token cache (NEVER localStorage; cleared on sign-out & disconnect)
const GMAIL_SESSION_STORAGE_KEY = 'aegis_gmail_session_token_v1';
let cachedGmailAccessToken: string | null = null;
let cachedGmailEmail: string | null = null;
let cachedGmailConnectedAt: number | null = null;
let isGmailSigningIn = false;

function hydrateGmailSessionFromTab(): void {
  if (cachedGmailAccessToken || typeof window === 'undefined') return;
  try {
    const raw = window.sessionStorage.getItem(GMAIL_SESSION_STORAGE_KEY);
    if (!raw) return;
    const parsed = JSON.parse(raw);
    if (
      parsed &&
      typeof parsed.accessToken === 'string' &&
      parsed.accessToken.length >= 16 &&
      typeof parsed.connectedAt === 'number' &&
      Date.now() - parsed.connectedAt < 55 * 60 * 1000
    ) {
      cachedGmailAccessToken = parsed.accessToken;
      cachedGmailEmail = typeof parsed.email === 'string' ? parsed.email : null;
      cachedGmailConnectedAt = parsed.connectedAt;
    } else {
      window.sessionStorage.removeItem(GMAIL_SESSION_STORAGE_KEY);
    }
  } catch {
    // Ignore restricted sessionStorage environments
  }
}

function persistGmailSessionInTab(): void {
  if (typeof window === 'undefined') return;
  try {
    if (cachedGmailAccessToken) {
      window.sessionStorage.setItem(
        GMAIL_SESSION_STORAGE_KEY,
        JSON.stringify({
          accessToken: cachedGmailAccessToken,
          email: cachedGmailEmail,
          connectedAt: cachedGmailConnectedAt || Date.now(),
        })
      );
    } else {
      window.sessionStorage.removeItem(GMAIL_SESSION_STORAGE_KEY);
    }
  } catch {
    // Ignore storage quota / sandbox restrictions
  }
}

hydrateGmailSessionFromTab();

type GmailTokenListener = (state: {
  connected: boolean;
  email: string | null;
  connectedAt: number | null;
}) => void;

const gmailTokenListeners = new Set<GmailTokenListener>();

function emitGmailTokenState() {
  const snapshot = {
    connected: Boolean(cachedGmailAccessToken),
    email: cachedGmailEmail,
    connectedAt: cachedGmailConnectedAt,
  };
  for (const listener of gmailTokenListeners) {
    try {
      listener(snapshot);
    } catch {
      // Ignore listener errors
    }
  }
}

// Note: Gmail tokens are NEVER cleared on Firebase onAuthStateChanged re-fires,
// because email/password or OTP sessions and initial hydration emit null before settling.
// Tokens are cleared ONLY on explicit Disconnect, explicit Sign Out, or confirmed 401 after refresh.

export function subscribeGmailTokenState(listener: GmailTokenListener): () => void {
  hydrateGmailSessionFromTab();
  gmailTokenListeners.add(listener);
  listener({
    connected: Boolean(cachedGmailAccessToken),
    email: cachedGmailEmail,
    connectedAt: cachedGmailConnectedAt,
  });
  return () => {
    gmailTokenListeners.delete(listener);
  };
}

export function getGmailAccessToken(): string | null {
  hydrateGmailSessionFromTab();
  return cachedGmailAccessToken;
}

export function getGmailAccountEmail(): string | null {
  hydrateGmailSessionFromTab();
  return cachedGmailEmail;
}

export function disconnectGmailSession(): void {
  cachedGmailAccessToken = null;
  cachedGmailEmail = null;
  cachedGmailConnectedAt = null;
  persistGmailSessionInTab();
  emitGmailTokenState();
}

export function isRunningInsideIframe(): boolean {
  if (typeof window === 'undefined') return false;
  try {
    return window.self !== window.top;
  } catch {
    return true;
  }
}

export interface FirebaseAuthErrorDetail {
  code: string;
  title: string;
  userMessage: string;
  fixInstruction: string;
  needsConsoleChange: boolean;
}

/**
 * Detailed, actionable error formatter for all Firebase Google/Email Auth failure codes.
 * Safely logs ONLY the error code into SafeDiagnostics (never tokens or PII).
 */
export function formatFirebaseAuthErrorDetailed(err: any): FirebaseAuthErrorDetail {
  const code = String(err?.code || 'auth/unknown');
  const currentHost =
    typeof window !== 'undefined' && window.location?.hostname
      ? window.location.hostname
      : 'your-app-domain';

  let detail: FirebaseAuthErrorDetail;

  switch (code) {
    case 'auth/unauthorized-domain':
      detail = {
        code,
        title: 'Domain Not Authorized in Firebase',
        userMessage: `Google Sign-In is blocked on "${currentHost}" because this domain is not allowlisted in Firebase Authentication.`,
        fixInstruction: `Open Firebase Console → Project "${FIREBASE_CONFIG_DIAGNOSTIC.projectId}" → Authentication → Settings → Authorized domains → Add "${currentHost}" (plus your preview & published URLs).`,
        needsConsoleChange: true,
      };
      break;
    case 'auth/operation-not-allowed':
      detail = {
        code,
        title: 'Google Sign-In Provider Disabled',
        userMessage: 'Google Sign-In is currently turned off in your Firebase project.',
        fixInstruction: `Open Firebase Console → Project "${FIREBASE_CONFIG_DIAGNOSTIC.projectId}" → Authentication → Sign-in method → Click Google → Toggle Enable ON → Select a support email → Save.`,
        needsConsoleChange: true,
      };
      break;
    case 'auth/popup-blocked':
      detail = {
        code,
        title: 'Browser Blocked the Sign-In Pop-up',
        userMessage: 'Your browser blocked the Google Sign-In pop-up window.',
        fixInstruction: 'Allow pop-ups for this site in your browser address bar, or click Sign in with Google again to continue via full-page redirect.',
        needsConsoleChange: false,
      };
      break;
    case 'auth/popup-closed-by-user':
      detail = {
        code,
        title: 'Sign-In Window Closed',
        userMessage: 'You closed the Google Sign-In window before finishing.',
        fixInstruction: 'Click "Sign in with Google" again and complete account selection.',
        needsConsoleChange: false,
      };
      break;
    case 'auth/cancelled-popup-request':
      detail = {
        code,
        title: 'Previous Sign-In Request Cancelled',
        userMessage: 'Another sign-in window was already opening, so the earlier request was cancelled.',
        fixInstruction: 'Wait a moment and click "Sign in with Google" once.',
        needsConsoleChange: false,
      };
      break;
    case 'auth/network-request-failed':
      detail = {
        code,
        title: 'Network Error',
        userMessage: 'Could not reach Google / Firebase authentication servers.',
        fixInstruction: 'Check your internet connection, disable strict ad-blockers blocking googleapis.com, and try again.',
        needsConsoleChange: false,
      };
      break;
    case 'auth/account-exists-with-different-credential':
      detail = {
        code,
        title: 'Account Uses Another Sign-In Method',
        userMessage: 'An account with this email already exists using a different sign-in method (such as Email & Password).',
        fixInstruction: 'Log in with your original method first, then link Google inside Settings → Account & Devices.',
        needsConsoleChange: false,
      };
      break;
    case 'auth/invalid-api-key':
      detail = {
        code,
        title: 'Invalid Firebase Web API Key',
        userMessage: 'The Firebase Web API key in firebase-applet-config.json was rejected by Google.',
        fixInstruction: `Check Firebase Console → Project Settings → General → Your apps (Web) and verify apiKey matches project "${FIREBASE_CONFIG_DIAGNOSTIC.projectId}".`,
        needsConsoleChange: true,
      };
      break;
    case 'auth/invalid-credential':
    case 'auth/wrong-password':
    case 'auth/user-not-found':
      detail = {
        code,
        title: 'Invalid Credentials',
        userMessage: 'Email or password is incorrect.',
        fixInstruction: 'Double-check your email and password, or switch to Email OTP.',
        needsConsoleChange: false,
      };
      break;
    case 'auth/email-already-in-use':
      detail = {
        code,
        title: 'Account Already Exists',
        userMessage: 'Unable to complete registration with those details.',
        fixInstruction: 'If you already have an account, switch to Log In.',
        needsConsoleChange: false,
      };
      break;
    case 'auth/too-many-requests':
      detail = {
        code,
        title: 'Too Many Attempts',
        userMessage: 'Too many authentication attempts. Please wait a few minutes and try again.',
        fixInstruction: 'Wait briefly before retrying.',
        needsConsoleChange: false,
      };
      break;
    default:
      detail = {
        code,
        title: 'Authentication Error',
        userMessage: err?.message || 'Authentication could not be completed. Please try again.',
        fixInstruction: 'Check the Safe Diagnostics panel for the exact Firebase error code.',
        needsConsoleChange: false,
      };
  }

  recordSafeDiagnostic({
    subsystem: 'firebase',
    code: detail.code,
    summary: detail.userMessage,
    hint: detail.fixInstruction,
  });

  return detail;
}

export function formatFirebasePhoneError(err: any): string {
  const detail = formatFirebaseAuthErrorDetailed(err);
  return detail.fixInstruction ? `${detail.userMessage} ${detail.fixInstruction}` : detail.userMessage;
}

/**
 * Smart Google Sign-In:
 * - Tries signInWithPopup first.
 * - Automatically falls back to signInWithRedirect if popup is blocked or if running in an iframe
 *   where popups fail with popup-blocked / operation-not-supported-in-this-environment.
 */
export async function signInWithGoogleSmart(): Promise<
  | { mode: 'popup'; credential: UserCredential }
  | { mode: 'redirect_started' }
> {
  try {
    const credential = await signInWithPopup(auth, googleAuthProvider);
    return { mode: 'popup', credential };
  } catch (err: any) {
    const code = String(err?.code || '');
    const shouldFallbackToRedirect =
      code === 'auth/popup-blocked' ||
      code === 'auth/operation-not-supported-in-this-environment' ||
      (isRunningInsideIframe() && code === 'auth/cancelled-popup-request');

    if (shouldFallbackToRedirect) {
      recordSafeDiagnostic({
        subsystem: 'firebase',
        code: `${code}_REDIRECT_FALLBACK`,
        summary: 'Popup sign-in blocked or restricted in iframe; switching to signInWithRedirect.',
      });
      await signInWithRedirect(auth, googleAuthProvider);
      return { mode: 'redirect_started' };
    }
    throw err;
  }
}

/**
 * Consumes a pending Google signInWithRedirect result on page load.
 */
export async function consumeGoogleRedirectResult(): Promise<UserCredential | null> {
  try {
    const result = await getRedirectResult(auth);
    return result;
  } catch (err: any) {
    formatFirebaseAuthErrorDetailed(err);
    throw err;
  }
}

const GMAIL_REDIRECT_PENDING_KEY = 'aegis_gmail_redirect_pending';

/**
 * Primary client-side Gmail OAuth connect via Firebase Auth (works inside AI Studio preview
 * using the provisioned firebase-applet-config.json OAuth client, with zero server secrets
 * and without reloading the app or wiping unlocked encryption keys).
 * Requests ONLY least-privilege gmail.readonly.
 */
export async function connectGmailWithGoogle(returnTab: string = 'gmail'): Promise<
  | { mode: 'popup'; user: User; accessToken: string; email: string; expiresInSec: number | null }
  | { mode: 'redirect_started' }
> {
  isGmailSigningIn = true;
  try {
    let result: UserCredential | null = null;
    let accessToken: string | undefined;

    const currentFbUser = auth.currentUser;
    const hasGoogleProvider = Boolean(
      currentFbUser?.providerData?.some((p) => p.providerId === 'google.com')
    );

    if (currentFbUser && hasGoogleProvider) {
      try {
        result = await reauthenticateWithPopup(currentFbUser, gmailAuthProvider);
        accessToken = GoogleAuthProvider.credentialFromResult(result)?.accessToken;
      } catch (reauthErr: any) {
        const reauthCode = String(reauthErr?.code || '');
        if (reauthCode === 'auth/user-mismatch' || reauthCode === 'auth/credential-already-in-use') {
          result = await signInWithPopup(auth, gmailAuthProvider);
          accessToken = GoogleAuthProvider.credentialFromResult(result)?.accessToken;
        } else {
          throw reauthErr;
        }
      }
    } else if (currentFbUser) {
      try {
        result = await linkWithPopup(currentFbUser, gmailAuthProvider);
        accessToken = GoogleAuthProvider.credentialFromResult(result)?.accessToken;
      } catch (linkErr: any) {
        const linkCode = String(linkErr?.code || '');
        const fromErrCred = GoogleAuthProvider.credentialFromError(linkErr);
        if (fromErrCred?.accessToken) {
          accessToken = fromErrCred.accessToken;
        } else if (
          linkCode === 'auth/provider-already-linked' ||
          linkCode === 'auth/credential-already-in-use' ||
          linkCode === 'auth/email-already-in-use'
        ) {
          result = await signInWithPopup(auth, gmailAuthProvider);
          accessToken = GoogleAuthProvider.credentialFromResult(result)?.accessToken;
        } else {
          throw linkErr;
        }
      }
    } else {
      result = await signInWithPopup(auth, gmailAuthProvider);
      accessToken = GoogleAuthProvider.credentialFromResult(result)?.accessToken;
    }

    if (!accessToken || !isLikelyGoogleAccessToken(accessToken)) {
      recordSafeDiagnostic({
        subsystem: 'google_oauth',
        code: 'NO_GMAIL_ACCESS_TOKEN',
        summary: 'Google sign-in returned no valid Google OAuth access token for gmail.readonly.',
      });
      throw new Error(
        'Google sign-in completed, but read-only Gmail permission was not granted. Please try again and check the Gmail access box.'
      );
    }

    // Best-effort tokeninfo inspection (POST form body, never query params) to capture
    // real expires_in, connected Gmail email, and confirm gmail.readonly scope was granted.
    const tokenInfo = await inspectGoogleTokenInBrowser(accessToken).catch(() => null);
    if (tokenInfo?.checked && !tokenInfo.valid) {
      throw Object.assign(
        new Error('The Google OAuth token returned by sign-in was already invalid or expired. Please click Connect Gmail again.'),
        { code: 'INVALID_GMAIL_ACCESS_TOKEN' }
      );
    }
    if (tokenInfo?.checked && tokenInfo.valid && !tokenInfo.hasGmailReadonly) {
      recordSafeDiagnostic({
        subsystem: 'google_oauth',
        code: 'SCOPE_MISSING',
        httpStatus: 403,
        summary: 'Google sign-in completed without the gmail.readonly scope.',
        hint: 'Click Connect Gmail again and check the permission box for "View your email messages and settings".',
      });
      throw Object.assign(
        new Error(
          'Google sign-in succeeded, but the read-only Gmail permission (gmail.readonly) was not checked. Please click Connect Gmail again and tick the Gmail access box.'
        ),
        { code: 'scope_missing' }
      );
    }

    const resolvedUser = result?.user || currentFbUser!;
    const resolvedEmail = tokenInfo?.email || resolvedUser?.email || 'Gmail Account';
    cachedGmailAccessToken = accessToken;
    cachedGmailEmail = resolvedEmail;
    cachedGmailConnectedAt = Date.now();
    persistGmailSessionInTab();
    emitGmailTokenState();
    return {
      mode: 'popup',
      user: resolvedUser,
      accessToken,
      email: resolvedEmail,
      expiresInSec: tokenInfo?.expiresInSec ?? null,
    };
  } catch (err: any) {
    const code = String(err?.code || '');
    const shouldFallbackToRedirect =
      code === 'auth/popup-blocked' ||
      code === 'auth/operation-not-supported-in-this-environment';

    if (shouldFallbackToRedirect && isRunningInsideIframe()) {
      recordSafeDiagnostic({
        subsystem: 'google_oauth',
        code: `${code}_IFRAME_POPUP_BLOCKED`,
        summary: 'Browser blocked the Google sign-in popup inside the preview iframe.',
        hint: 'Allow pop-ups for this site in your browser address bar, then click Connect Gmail with Google again.',
      });
      throw new Error(
        'Your browser blocked the Google sign-in pop-up window (full-page redirects are blocked inside the preview iframe). Please allow pop-ups for this site in your browser address bar and click "Connect Gmail with Google" again.'
      );
    }

    if (shouldFallbackToRedirect && !isRunningInsideIframe()) {
      try {
        sessionStorage.setItem(
          GMAIL_REDIRECT_PENDING_KEY,
          JSON.stringify({ returnTab, ts: Date.now() })
        );
      } catch {
        // Ignore storage errors
      }
      recordSafeDiagnostic({
        subsystem: 'google_oauth',
        code: `${code}_REDIRECT_FALLBACK`,
        summary: 'Popup blocked for Gmail connect; switching to redirect.',
      });
      await signInWithRedirect(auth, gmailAuthProvider);
      return { mode: 'redirect_started' };
    }

    if (err?.code) {
      const detail = formatFirebaseAuthErrorDetailed(err);
      throw new Error(`${detail.userMessage} ${detail.fixInstruction}`);
    }
    throw err;
  } finally {
    isGmailSigningIn = false;
  }
}

/**
 * Captures an in-memory Gmail OAuth access token if the user returned from a popup-blocked redirect.
 */
export async function consumeGmailRedirectResult(): Promise<{
  connected: boolean;
  email: string | null;
  returnTab?: string;
}> {
  let pendingReturnTab: string | undefined;
  try {
    const raw = sessionStorage.getItem(GMAIL_REDIRECT_PENDING_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed?.returnTab) pendingReturnTab = String(parsed.returnTab);
      sessionStorage.removeItem(GMAIL_REDIRECT_PENDING_KEY);
    }
  } catch {
    // Ignore
  }

  if (!pendingReturnTab) {
    return { connected: Boolean(cachedGmailAccessToken), email: cachedGmailEmail };
  }

  try {
    const result = await getRedirectResult(auth);
    if (result) {
      const cred = GoogleAuthProvider.credentialFromResult(result);
      if (cred?.accessToken) {
        cachedGmailAccessToken = cred.accessToken;
        cachedGmailEmail = result.user.email || 'Gmail Account';
        cachedGmailConnectedAt = Date.now();
        persistGmailSessionInTab();
        emitGmailTokenState();
        return {
          connected: true,
          email: cachedGmailEmail,
          returnTab: pendingReturnTab,
        };
      }
    }
  } catch (err: any) {
    formatFirebaseAuthErrorDetailed(err);
  }
  return { connected: Boolean(cachedGmailAccessToken), email: cachedGmailEmail, returnTab: pendingReturnTab };
}

// ---------- Existing AegisNotify Types & Firestore Helpers ----------

export type BrowserNotificationChoice = 'granted' | 'denied' | 'default' | 'skipped' | 'unsupported';

export interface UserPrivacyConsentState {
  onboardingCompleted: boolean;
  consentGranted: boolean;
  allowCatalogAndConnections: boolean;
  allowEncryptedConnectionStorage: boolean;
  browserNotificationsChoice: BrowserNotificationChoice;
  revoked: boolean;
  updatedAt: string;
}

export interface StoredUserProfileDoc {
  uid: string;
  email?: string | null;
  displayName?: string | null;
  fullName?: string | null;
  ageRange?: AgeRangeBucket | null;
  isMinor?: boolean;
  parentalConsentNoteShown?: boolean;
  termsAcceptedAt?: string | null;
  passphraseSet?: boolean;
  keySetupCompleted?: boolean;
  onboardingCompleted?: boolean;
}

export type ChatRolePreset =
  | 'sentinel_analyst'
  | 'incident_responder'
  | 'policy_advisor'
  | 'fast_triage'
  | 'custom';

export type GeminiChatModel = 'gemini-4-hydrogen' | 'gemini-3.1-flash-lite' | string;

export interface FirestoreChatThread {
  id: string;
  title: string;
  rolePreset: ChatRolePreset;
  systemInstruction: string;
  model: GeminiChatModel;
  messageCount?: number;
  createdAt?: Date;
  updatedAt?: Date;
}

export interface FirestoreChatMessage {
  id: string;
  role: 'user' | 'model';
  text: string;
  model?: string;
  createdAt?: Date;
}

export async function loadFirebaseUserProfile(uid: string): Promise<StoredUserProfileDoc | null> {
  if (!uid) return null;
  try {
    const snap = await getDoc(doc(db, 'users', uid));
    if (snap.exists()) {
      return snap.data() as StoredUserProfileDoc;
    }
  } catch (err: any) {
    recordSafeDiagnostic({
      subsystem: 'firebase',
      code: String(err?.code || 'firestore/read-failed'),
      summary: 'Could not read Firestore user profile document.',
    });
  }
  return null;
}

/**
 * Saves privacy-minimal user registration fields (fullName, ageRange, flags) to Firestore users/{uid}.
 * Never stores exact date of birth, password, or encryption passphrase.
 */
export async function saveSignupProfileToFirestore(
  uid: string,
  profile: {
    email?: string | null;
    fullName: string;
    ageRange: AgeRangeBucket;
    isMinor: boolean;
    parentalConsentNoteShown: boolean;
    termsAcceptedAt: string;
    passphraseSet: boolean;
    authProvider: 'google' | 'password' | 'email_otp' | 'phone';
  }
): Promise<boolean> {
  if (!uid) return false;
  try {
    const ref = doc(db, 'users', uid);
    const existing = await getDoc(ref).catch(() => null);
    const payload: Record<string, any> = {
      uid,
      ...(profile.email ? { email: profile.email } : {}),
      displayName: profile.fullName,
      fullName: profile.fullName,
      ageRange: profile.ageRange,
      isMinor: profile.isMinor,
      parentalConsentNoteShown: profile.parentalConsentNoteShown,
      termsAcceptedAt: profile.termsAcceptedAt,
      passphraseSet: profile.passphraseSet,
      keySetupCompleted: profile.passphraseSet,
      role: 'USER',
      authProvider: profile.authProvider,
      updatedAt: serverTimestamp(),
      ...(existing?.exists() ? {} : { createdAt: serverTimestamp() }),
    };
    await setDoc(ref, payload, { merge: true });
    return true;
  } catch (err: any) {
    recordSafeDiagnostic({
      subsystem: 'firebase',
      code: String(err?.code || 'firestore/write-failed'),
      summary: 'Could not save user profile to Firestore users/{uid}. Ensure updated firestore.rules are published.',
    });
    return false;
  }
}

export async function syncFirebaseUserProfile(user: User, method = 'google'): Promise<void> {
  if (!user?.uid) return;
  try {
    const ref = doc(db, 'users', user.uid);
    const existing = await getDoc(ref).catch(() => null);
    await setDoc(
      ref,
      {
        uid: user.uid,
        ...(user.email ? { email: user.email } : {}),
        ...(user.displayName ? { displayName: user.displayName } : {}),
        ...(user.photoURL ? { photoURL: user.photoURL } : {}),
        ...(user.phoneNumber ? { phoneNumber: user.phoneNumber } : {}),
        role: 'USER',
        authProvider:
          method === 'google' || method === 'phone' || method === 'email_otp' || method === 'password'
            ? method
            : 'google',
        emailVerified: Boolean(user.emailVerified),
        lastLoginAt: new Date().toISOString(),
        updatedAt: serverTimestamp(),
        ...(existing?.exists() ? {} : { createdAt: serverTimestamp() }),
      },
      { merge: true }
    );
  } catch {
    // Non-fatal if Firestore rules/network restrict profile sync
  }
}

export async function saveOnboardingAndConsent(
  userId: string,
  payload: {
    allowCatalogAndConnections: boolean;
    allowEncryptedConnectionStorage: boolean;
    browserNotificationsChoice: BrowserNotificationChoice;
    revoked: boolean;
  }
): Promise<UserPrivacyConsentState> {
  const state: UserPrivacyConsentState = {
    onboardingCompleted: true,
    consentGranted:
      payload.allowCatalogAndConnections && payload.allowEncryptedConnectionStorage && !payload.revoked,
    allowCatalogAndConnections: payload.allowCatalogAndConnections,
    allowEncryptedConnectionStorage: payload.allowEncryptedConnectionStorage,
    browserNotificationsChoice: payload.browserNotificationsChoice,
    revoked: payload.revoked,
    updatedAt: new Date().toISOString(),
  };

  try {
    if (typeof window !== 'undefined') {
      window.localStorage.setItem(`aegis_consent_${userId}`, JSON.stringify(state));
    }
  } catch {
    // Ignore storage quota issues
  }

  try {
    if (auth.currentUser?.uid) {
      await setDoc(
        doc(db, 'users', auth.currentUser.uid),
        {
          onboardingCompleted: true,
          consentGranted: state.consentGranted,
          updatedAt: serverTimestamp(),
        },
        { merge: true }
      );
    }
  } catch {
    // Fallback to local state cleanly
  }

  return state;
}

export function loadLocalOnboardingConsent(userId: string): UserPrivacyConsentState | null {
  try {
    if (typeof window === 'undefined') return null;
    const raw = window.localStorage.getItem(`aegis_consent_${userId}`);
    if (!raw) return null;
    return JSON.parse(raw) as UserPrivacyConsentState;
  } catch {
    return null;
  }
}

export async function loadEncryptedKeyBackupFromFirestore(uid: string): Promise<any | null> {
  if (!uid) return null;
  try {
    const snap = await getDoc(doc(db, 'users', uid, 'keyBackups', 'default'));
    if (snap.exists()) {
      const data = snap.data();
      return {
        ...data,
        userId: data.uid || uid,
        ecdhPublicJwk:
          typeof data.ecdhPublicJwkJson === 'string'
            ? JSON.parse(data.ecdhPublicJwkJson)
            : data.ecdhPublicJwk,
        ecdsaPublicJwk:
          typeof data.ecdsaPublicJwkJson === 'string'
            ? JSON.parse(data.ecdsaPublicJwkJson)
            : data.ecdsaPublicJwk,
      };
    }
  } catch {
    // Non-fatal fallback
  }
  return null;
}

export async function saveEncryptedKeyBackupToFirestore(uid: string, backup: any): Promise<void> {
  if (!uid || !backup) return;
  try {
    const ref = doc(db, 'users', uid, 'keyBackups', 'default');
    const existing = await getDoc(ref).catch(() => null);
    await setDoc(
      ref,
      {
        uid,
        v: 1,
        kdf: backup.kdf || 'PBKDF2-HMAC-SHA256',
        iterations: backup.iterations || 600_000,
        cipher: backup.cipher || 'AES-256-GCM',
        salt: backup.salt,
        iv: backup.iv,
        encryptedPrivateKeysBundle: backup.encryptedPrivateKeysBundle,
        ed25519PublicKey: backup.ed25519PublicKey,
        ed25519Kid: backup.ed25519Kid,
        fingerprintHex: backup.fingerprintHex || '',
        fingerprintWords: Array.isArray(backup.fingerprintWords) ? backup.fingerprintWords : [],
        ecdhPublicJwkJson: JSON.stringify(backup.ecdhPublicJwk || {}),
        ecdsaPublicJwkJson: JSON.stringify(backup.ecdsaPublicJwk || {}),
        updatedAt: serverTimestamp(),
        ...(existing?.exists() ? {} : { createdAt: serverTimestamp() }),
      },
      { merge: true }
    );
  } catch (err: any) {
    recordSafeDiagnostic({
      subsystem: 'firebase',
      code: String(err?.code || 'firestore/keybackup-write-failed'),
      summary: 'Could not mirror encrypted key backup to Firestore (server backup still active).',
    });
  }
}

export async function saveSmartSecuritySettingsToFirestore(
  uid: string,
  settings: Record<string, any>
): Promise<void> {
  if (!uid) return;
  try {
    await setDoc(
      doc(db, 'users', uid),
      {
        ...(typeof settings.inactivityTimeoutDays === 'number'
          ? { inactivityTimeoutDays: settings.inactivityTimeoutDays }
          : {}),
        updatedAt: serverTimestamp(),
      },
      { merge: true }
    );
  } catch {
    // Non-fatal fallback
  }
}

export async function deleteUserProfileInFirestore(uid: string): Promise<void> {
  if (!uid) return;
  try {
    await deleteDoc(doc(db, 'users', uid));
  } catch {
    // Non-fatal fallback
  }
}

export async function saveDedupSettingsToFirestore(
  uid: string,
  settings: Record<string, any>
): Promise<void> {
  if (!uid) return;
  try {
    await setDoc(
      doc(db, 'users', uid, 'settings', 'dedup'),
      {
        ...settings,
        updatedAt: serverTimestamp(),
      },
      { merge: true }
    );
  } catch {
    // Non-fatal
  }
}

export async function loadPriorityModelFromFirestore(uid: string): Promise<any | null> {
  if (!uid) return null;
  try {
    const snap = await getDoc(doc(db, 'users', uid, 'settings', 'priorityModel'));
    if (snap.exists()) {
      return snap.data();
    }
  } catch {
    // Non-fatal
  }
  return null;
}

export async function savePriorityModelToFirestore(
  uid: string,
  modelData: Record<string, any>
): Promise<void> {
  if (!uid) return;
  try {
    await setDoc(
      doc(db, 'users', uid, 'settings', 'priorityModel'),
      {
        ...modelData,
        updatedAt: serverTimestamp(),
      },
      { merge: true }
    );
  } catch {
    // Non-fatal
  }
}

export function subscribeChatThreads(
  uid: string,
  onNext: (threads: FirestoreChatThread[]) => void,
  onError?: (err: Error) => void
): () => void {
  if (!uid || !auth.currentUser || auth.currentUser.uid !== uid) {
    onNext([]);
    return () => {};
  }
  try {
    // Filter explicitly by uid so Firestore's strict allow list rule (resource.data.uid == request.auth.uid)
    // passes immediately without requiring a composite index; sort descending by updatedAt in memory.
    const q = query(collection(db, 'users', uid, 'chatThreads'), where('uid', '==', uid));
    return onSnapshot(
      q,
      (snap) => {
        const list: FirestoreChatThread[] = snap.docs
          .map((d) => {
            const data = d.data();
            return {
              id: d.id,
              title: String(data.title || 'Chat'),
              rolePreset: (data.rolePreset || 'sentinel_analyst') as ChatRolePreset,
              systemInstruction: String(data.systemInstruction || ''),
              model: String(data.model || 'gemini-4-hydrogen'),
              messageCount: typeof data.messageCount === 'number' ? data.messageCount : 0,
              createdAt: data.createdAt?.toDate ? data.createdAt.toDate() : undefined,
              updatedAt: data.updatedAt?.toDate ? data.updatedAt.toDate() : undefined,
            };
          })
          .sort((a, b) => {
            const ta = a.updatedAt ? a.updatedAt.getTime() : 0;
            const tb = b.updatedAt ? b.updatedAt.getTime() : 0;
            return tb - ta;
          });
        onNext(list);
      },
      (err) => {
        onError?.(err);
      }
    );
  } catch (err: any) {
    onError?.(err instanceof Error ? err : new Error(String(err)));
    onNext([]);
    return () => {};
  }
}

export function subscribeChatMessages(
  uid: string,
  threadId: string,
  onNext: (messages: FirestoreChatMessage[]) => void,
  onError?: (err: Error) => void
): () => void {
  if (!uid || !threadId || !auth.currentUser || auth.currentUser.uid !== uid) {
    onNext([]);
    return () => {};
  }
  try {
    // Filter explicitly by uid so Firestore's strict allow list rule passes without a composite index.
    const q = query(
      collection(db, 'users', uid, 'chatThreads', threadId, 'messages'),
      where('uid', '==', uid)
    );
    return onSnapshot(
      q,
      (snap) => {
        const list: FirestoreChatMessage[] = snap.docs
          .map((d) => {
            const data = d.data();
            return {
              id: d.id,
              role: (data.role === 'model' ? 'model' : 'user') as 'user' | 'model',
              text: String(data.text || ''),
              model: data.model ? String(data.model) : undefined,
              createdAt: data.createdAt?.toDate ? data.createdAt.toDate() : undefined,
            };
          })
          .sort((a, b) => {
            const ta = a.createdAt ? a.createdAt.getTime() : 0;
            const tb = b.createdAt ? b.createdAt.getTime() : 0;
            return ta - tb;
          });
        onNext(list);
      },
      (err) => {
        onError?.(err);
      }
    );
  } catch (err: any) {
    onError?.(err instanceof Error ? err : new Error(String(err)));
    onNext([]);
    return () => {};
  }
}

export async function createChatThreadInFirestore(
  uid: string,
  payload: {
    title: string;
    rolePreset: ChatRolePreset;
    systemInstruction: string;
    model: GeminiChatModel;
  }
): Promise<string> {
  const safeTitle = (payload.title || 'New Chat').trim().slice(0, 120) || 'New Chat';
  const safeInstruction =
    (payload.systemInstruction || 'Assist clearly with AegisNotify tasks.').trim().slice(0, 2000) ||
    'Assist clearly with AegisNotify tasks.';
  const safeModel = String(payload.model || 'gemini-4-hydrogen').trim().slice(0, 80);

  const ref = await addDoc(collection(db, 'users', uid, 'chatThreads'), {
    uid,
    title: safeTitle,
    rolePreset: payload.rolePreset || 'sentinel_analyst',
    systemInstruction: safeInstruction,
    model: safeModel,
    messageCount: 0,
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  });
  return ref.id;
}

export async function updateChatThreadInFirestore(
  uid: string,
  threadId: string,
  patch: Partial<{
    title: string;
    rolePreset: ChatRolePreset;
    systemInstruction: string;
    model: GeminiChatModel;
    messageCount: number;
  }>
): Promise<void> {
  const cleanPatch: Record<string, any> = {
    updatedAt: serverTimestamp(),
  };
  if (typeof patch.title === 'string' && patch.title.trim()) {
    cleanPatch.title = patch.title.trim().slice(0, 120);
  }
  if (patch.rolePreset) {
    cleanPatch.rolePreset = patch.rolePreset;
  }
  if (typeof patch.systemInstruction === 'string' && patch.systemInstruction.trim()) {
    cleanPatch.systemInstruction = patch.systemInstruction.trim().slice(0, 2000);
  }
  if (typeof patch.model === 'string' && patch.model.trim()) {
    cleanPatch.model = patch.model.trim().slice(0, 80);
  }
  if (typeof patch.messageCount === 'number' && Number.isFinite(patch.messageCount)) {
    cleanPatch.messageCount = Math.max(0, Math.min(500, Math.floor(patch.messageCount)));
  }
  await updateDoc(doc(db, 'users', uid, 'chatThreads', threadId), cleanPatch);
}

export async function deleteChatThreadInFirestore(uid: string, threadId: string): Promise<void> {
  await deleteDoc(doc(db, 'users', uid, 'chatThreads', threadId));
}

export async function addChatMessageInFirestore(
  uid: string,
  threadId: string,
  msg: {
    role: 'user' | 'model';
    text: string;
    model?: string;
  }
): Promise<string> {
  const safeText = String(msg.text || '').trim().slice(0, 20000);
  const safeModel = String(msg.model || 'gemini-4-hydrogen').trim().slice(0, 80);
  const ref = await addDoc(collection(db, 'users', uid, 'chatThreads', threadId, 'messages'), {
    uid,
    threadId,
    role: msg.role === 'model' ? 'model' : 'user',
    text: safeText || '(empty)',
    model: safeModel,
    createdAt: serverTimestamp(),
  });
  await updateDoc(doc(db, 'users', uid, 'chatThreads', threadId), {
    updatedAt: serverTimestamp(),
  }).catch(() => {});
  return ref.id;
}

export {
  app,
  auth,
  db,
  googleAuthProvider,
  gmailAuthProvider,
  EmailAuthProvider,
  signInWithPopup,
  signInWithRedirect,
  getRedirectResult,
  signOut,
  onAuthStateChanged,
  linkWithPopup,
  linkWithCredential,
  unlink,
  reauthenticateWithCredential,
  reauthenticateWithPopup,
  updateEmail,
  deleteUser,
  createUserWithEmailAndPassword,
  signInWithEmailAndPassword,
  sendEmailVerification,
  sendPasswordResetEmail,
  type User,
};
