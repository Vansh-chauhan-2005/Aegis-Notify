'use client';

import React, { useState, useEffect } from 'react';
import {
  Mail,
  Lock,
  Smartphone,
  ArrowRight,
  CheckCircle2,
  AlertCircle,
  KeyRound,
  ShieldCheck,
  Eye,
  EyeOff,
  RefreshCw,
  User,
  Calendar,
  Wand2,
  Download,
  AlertTriangle,
  ShieldAlert,
  ArrowLeft,
} from 'lucide-react';
import { AegisGlyphLogo } from './NothingLogos.js';
import SafeDiagnosticsPanel from './SafeDiagnosticsPanel.js';
import {
  auth,
  signInWithGoogleSmart,
  consumeGoogleRedirectResult,
  syncFirebaseUserProfile,
  loadFirebaseUserProfile,
  saveSignupProfileToFirestore,
  formatFirebaseAuthErrorDetailed,
  saveEncryptedKeyBackupToFirestore,
  loadEncryptedKeyBackupFromFirestore,
  saveSmartSecuritySettingsToFirestore,
  sendEmailVerification,
  type FirebaseAuthErrorDetail,
} from '../lib/firebase/client.js';
import {
  readDeviceHint,
  writeDeviceHint,
  forgetDeviceHint,
  determineInitialAuthTab,
  getOrCreateDeviceId,
  validatePasswordStrength,
  DEFAULT_INACTIVITY_TIMEOUT_DAYS,
} from '../lib/auth/deviceMemory.js';
import {
  validateFullName,
  evaluateAgePrivacy,
  validateEncryptionPassphrase,
  generateCryptographicPassphrase,
  buildRecoverySheetText,
} from '../lib/auth/signupValidation.js';
import {
  createEncryptedCombinedKeyBackup,
  type EncryptedCombinedKeyBackup,
} from '../lib/auth/keyVaultBackup.js';
import type { UnlockedSigningKey } from '../lib/provenance/browserCrypto.js';
import type { EphemeralSessionKeyRing } from '../lib/ephemeral/crypto.js';
import { safeReadJson } from '../lib/http/safeJson.js';
import type { UserCredential } from 'firebase/auth';

export interface SmartAuthCompletedPayload {
  user: {
    id: string;
    firebaseUid?: string;
    phoneNumber?: string;
    email?: string;
    displayName?: string;
    fullName?: string;
    ageRange?: string;
    emailVerified?: boolean;
    role: string;
  };
  token: string;
  isNewUser: boolean;
  isNewDevice: boolean;
  onboardingCompleted: boolean;
  needsProfileSetup?: boolean;
  emailVerified: boolean;
  requiresEmailVerification: boolean;
  inactivityTimeoutDays: number;
  hasKeyBackup: boolean;
  keyBackup: EncryptedCombinedKeyBackup | null;
  unlockedSigningKey: UnlockedSigningKey | null;
  ephemeralKeyRing: EphemeralSessionKeyRing | null;
}

interface SmartAuthFlowProps {
  initialStep?: 'auth' | 'verify_email' | 'key_setup';
  pendingContext?: SmartAuthCompletedPayload;
  onBack?: () => void;
  onAuthComplete: (payload: SmartAuthCompletedPayload) => void;
}

async function emitSafeAuthTelemetry(
  eventType: 'SIGNUP_STARTED' | 'SIGNUP_COMPLETED' | 'PASSPHRASE_SET',
  metadata: Record<string, string | number | boolean> = {}
) {
  try {
    await fetch('/api/v1/auth/telemetry', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ eventType, metadata }),
    });
  } catch {
    // Telemetry must never block auth
  }
}

function StrengthMeterBar({
  score,
  label,
}: {
  score: number;
  label: string;
}) {
  const colors = ['bg-rose-500', 'bg-rose-500', 'bg-amber-500', 'bg-emerald-500', 'bg-emerald-600'];
  const activeColor = colors[Math.min(4, Math.max(0, score))];
  return (
    <div className="mt-1.5 space-y-1">
      <div className="grid grid-cols-4 gap-1" aria-hidden="true">
        {[1, 2, 3, 4].map((seg) => (
          <div
            key={seg}
            className={`h-1.5 rounded-full transition-colors ${
              score >= seg ? activeColor : 'bg-[#E5DDD0]'
            }`}
          />
        ))}
      </div>
      <div className="text-[11px] text-[#464451] font-medium">Strength: {label}</div>
    </div>
  );
}

export default function SmartAuthFlow({
  initialStep = 'auth',
  pendingContext,
  onBack,
  onAuthComplete,
}: SmartAuthFlowProps) {
  const deviceHint = readDeviceHint();
  const [step, setStep] = useState<'auth' | 'verify_email' | 'key_setup'>(initialStep);
  const [tab, setTab] = useState<'login' | 'signup' | 'otp'>(() =>
    determineInitialAuthTab(deviceHint) === 'login' ? 'login' : 'login'
  );

  // Shared / Login state
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [rememberEmail, setRememberEmail] = useState(true);
  const [keepSignedIn, setKeepSignedIn] = useState(true);

  // Enhanced Signup fields (Problem 1)
  const [fullName, setFullName] = useState(pendingContext?.user.displayName || '');
  const [ageInput, setAgeInput] = useState('');
  const [termsAccepted, setTermsAccepted] = useState(false);

  // Separate Encryption Passphrase fields (used in Create Account AND Google new-user key_setup)
  const [vaultPassphrase, setVaultPassphrase] = useState('');
  const [vaultPassphraseConfirm, setVaultPassphraseConfirm] = useState('');
  const [showVaultPassphrase, setShowVaultPassphrase] = useState(false);
  const [passphraseUnderstood, setPassphraseUnderstood] = useState(false);
  const [recoveryDownloaded, setRecoveryDownloaded] = useState(false);

  // OTP state
  const [otpEmail, setOtpEmail] = useState('');
  const [otpCode, setOtpCode] = useState('');
  const [otpSent, setOtpSent] = useState(false);

  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [googleErrorDetail, setGoogleErrorDetail] = useState<FirebaseAuthErrorDetail | null>(null);
  const [infoMsg, setInfoMsg] = useState<string | null>(null);

  useEffect(() => {
    setStep(initialStep);
    if (pendingContext?.user.displayName && !fullName) {
      setFullName(pendingContext.user.displayName);
    }
  }, [initialStep, pendingContext]);

  const persistAndComplete = (payload: SmartAuthCompletedPayload) => {
    try {
      window.localStorage.setItem('aegis_auth_token', payload.token);
      window.localStorage.setItem('aegis_user', JSON.stringify(payload.user));
    } catch {
      // Ignore storage errors
    }
    onAuthComplete(payload);
  };

  const completeFirebaseGoogleCredential = async (result: UserCredential) => {
    const idToken = await result.user.getIdToken();
    await syncFirebaseUserProfile(result.user, 'google');

    const deviceId = getOrCreateDeviceId();
    const res = await fetch('/api/v1/auth/firebase/session', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        firebaseIdToken: idToken,
        method: 'Google',
        deviceId,
        keepSignedIn,
      }),
    });
    const json = await safeReadJson(res);
    if (!res.ok || !json?.success || !json?.data?.token) {
      throw new Error(json?.message || 'Unable to establish Aegis session from Google Sign-In.');
    }

    const d = json.data;
    const fbProfile = await loadFirebaseUserProfile(result.user.uid);
    let keyBackup: EncryptedCombinedKeyBackup | null = d.keyBackup || null;
    if (!keyBackup) {
      keyBackup = (await loadEncryptedKeyBackupFromFirestore(result.user.uid).catch(
        () => null
      )) as EncryptedCombinedKeyBackup | null;
    }

    const hasKeyBackup = Boolean(d.hasKeyBackup || keyBackup);
    const hasProfileCompleted = Boolean(fbProfile?.ageRange && fbProfile?.passphraseSet);
    const needsProfileSetup = Boolean(d.isNewUser || !hasKeyBackup || !hasProfileCompleted);

    writeDeviceHint({
      returning: true,
      lastMethod: 'google',
      rememberEmail,
      emailForMasking: result.user.email || undefined,
    });

    persistAndComplete({
      user: {
        ...d.user,
        firebaseUid: result.user.uid,
        displayName: fbProfile?.fullName || d.user?.displayName || result.user.displayName || undefined,
        fullName: fbProfile?.fullName || undefined,
        ageRange: fbProfile?.ageRange || undefined,
      },
      token: d.token,
      isNewUser: Boolean(d.isNewUser),
      isNewDevice: Boolean(d.isNewDevice),
      onboardingCompleted: Boolean(d.onboardingCompleted && !needsProfileSetup),
      needsProfileSetup,
      emailVerified: Boolean(d.emailVerified ?? true),
      requiresEmailVerification: false,
      inactivityTimeoutDays: d.inactivityTimeoutDays || DEFAULT_INACTIVITY_TIMEOUT_DAYS,
      hasKeyBackup,
      keyBackup,
      unlockedSigningKey: null,
      ephemeralKeyRing: null,
    });
  };

  // Handle pending signInWithRedirect result on page load (iframe / popup-blocked fallback)
  useEffect(() => {
    if (step !== 'auth') return;
    let active = true;
    void (async () => {
      try {
        const redirectCred = await consumeGoogleRedirectResult();
        if (!active || !redirectCred) return;
        setLoading(true);
        setErrorMsg(null);
        setGoogleErrorDetail(null);
        await completeFirebaseGoogleCredential(redirectCred);
      } catch (err: any) {
        if (!active) return;
        const detail = formatFirebaseAuthErrorDetailed(err);
        setGoogleErrorDetail(detail);
        setErrorMsg(detail.userMessage);
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [step]);

  const handleGoogleSignIn = async () => {
    setLoading(true);
    setErrorMsg(null);
    setGoogleErrorDetail(null);
    setInfoMsg(null);
    try {
      const outcome = await signInWithGoogleSmart();
      if (outcome.mode === 'redirect_started') {
        setInfoMsg('Redirecting to Google Sign-In...');
        return;
      }
      await completeFirebaseGoogleCredential(outcome.credential);
    } catch (err: any) {
      if (err?.code) {
        const detail = formatFirebaseAuthErrorDetailed(err);
        setGoogleErrorDetail(detail);
        setErrorMsg(detail.userMessage);
      } else {
        setErrorMsg(err?.message || 'Google Sign-In could not be completed.');
      }
    } finally {
      setLoading(false);
    }
  };

  const handleGeneratePassphrase = () => {
    try {
      const generated = generateCryptographicPassphrase(5);
      setVaultPassphrase(generated);
      setVaultPassphraseConfirm(generated);
      setShowVaultPassphrase(true);
      setRecoveryDownloaded(false);
      setInfoMsg(
        'Generated a 5-word cryptographic passphrase in your browser. Save it safely or download the recovery sheet before continuing.'
      );
    } catch (err: any) {
      setErrorMsg(err?.message || 'Could not generate a passphrase in this browser.');
    }
  };

  const handleDownloadRecoverySheet = (accountEmail: string, accountName?: string) => {
    if (!vaultPassphrase.trim()) return;
    const text = buildRecoverySheetText({
      email: accountEmail || 'your-account',
      fullName: accountName?.trim() || undefined,
      passphrase: vaultPassphrase,
    });
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegisnotify-recovery-sheet-${new Date().toISOString().slice(0, 10)}.txt`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    setRecoveryDownloaded(true);
  };

  const handleEmailPasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setGoogleErrorDetail(null);
    setInfoMsg(null);

    const normalizedEmail = email.trim().toLowerCase();
    if (!normalizedEmail || !password) {
      setErrorMsg('Please enter both your email address and password.');
      return;
    }

    // Enhanced Create Account validation (Problem 1)
    let validatedName = '';
    let evaluatedAge = evaluateAgePrivacy(ageInput);

    if (tab === 'signup') {
      void emitSafeAuthTelemetry('SIGNUP_STARTED', { method: 'email_password' });

      const nameCheck = validateFullName(fullName);
      if (!nameCheck.valid) {
        setErrorMsg(nameCheck.error || 'Please enter a valid full name.');
        return;
      }
      validatedName = nameCheck.trimmed;

      evaluatedAge = evaluateAgePrivacy(ageInput);
      if (!evaluatedAge.valid || !evaluatedAge.ageRange || evaluatedAge.blockedUnder13) {
        setErrorMsg(evaluatedAge.error || 'You must be at least 13 years old to create an account.');
        return;
      }

      const pwStrength = validatePasswordStrength(password);
      if (!pwStrength.valid) {
        setErrorMsg(
          pwStrength.feedback[0] ||
            'Password must be at least 10 characters with uppercase, lowercase, number, and symbol.'
        );
        return;
      }

      if (password !== confirmPassword) {
        setErrorMsg('Login passwords do not match.');
        return;
      }

      const passStrength = validateEncryptionPassphrase(vaultPassphrase, password);
      if (!passStrength.valid) {
        setErrorMsg(
          passStrength.feedback[0] ||
            'Encryption passphrase must be at least 12 characters or a 5-word passphrase and different from your login password.'
        );
        return;
      }

      if (vaultPassphrase !== vaultPassphraseConfirm) {
        setErrorMsg('Encryption passphrases do not match.');
        return;
      }

      if (!passphraseUnderstood) {
        setErrorMsg('Please confirm that you understand your encryption passphrase can never be recovered.');
        return;
      }

      if (!termsAccepted) {
        setErrorMsg('Please accept the Terms of Service and Privacy Policy to continue.');
        return;
      }
    }

    setLoading(true);
    try {
      const endpoint = tab === 'signup' ? '/api/v1/auth/register' : '/api/v1/auth/login';
      const requestBody =
        tab === 'signup'
          ? {
              email: normalizedEmail,
              password,
              fullName: validatedName,
              ageRange: evaluatedAge.ageRange,
              isMinor: evaluatedAge.isMinor,
              termsAccepted: true,
              passphraseSet: true,
            }
          : {
              email: normalizedEmail,
              password,
            };

      const res = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-aegis-device-id': getOrCreateDeviceId(),
        },
        body: JSON.stringify(requestBody),
      });
      const json = await safeReadJson(res);
      if (!res.ok || !json?.success) {
        throw new Error(json?.message || json?.error || 'Authentication failed. Please try again.');
      }

      let token = json.token || json.data?.token;
      let rawUser = json.user || json.data?.user;

      if (!token && tab === 'signup') {
        const loginRes = await fetch('/api/v1/auth/login', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'x-aegis-device-id': getOrCreateDeviceId(),
          },
          body: JSON.stringify({
            email: normalizedEmail,
            password,
          }),
        });
        const loginJson = await safeReadJson(loginRes);
        if (!loginRes.ok || !loginJson?.success) {
          throw new Error(
            loginJson?.message || 'Account created. Please sign in with your new credentials.'
          );
        }
        token = loginJson.token || loginJson.data?.token;
        rawUser = loginJson.user || loginJson.data?.user || rawUser;
      }

      if (!token || !rawUser) {
        throw new Error('Server did not return a valid session token.');
      }

      const userId = String(rawUser.id || rawUser._id || normalizedEmail);
      let createdBackup: EncryptedCombinedKeyBackup | null =
        json.keyBackup || json.data?.keyBackup || null;
      let unlockedSigningKey: UnlockedSigningKey | null = null;
      let ephemeralKeyRing: EphemeralSessionKeyRing | null = null;

      // Client-side zero-knowledge key generation & PBKDF2 (600,000 iterations) encryption
      if (tab === 'signup') {
        const localPassphrase = vaultPassphrase;
        // Immediately wipe passphrase strings from React state after copying locally
        setVaultPassphrase('');
        setVaultPassphraseConfirm('');

        const created = await createEncryptedCombinedKeyBackup(userId, localPassphrase);
        createdBackup = created.backup;
        unlockedSigningKey = created.unlockedSigningKey;
        ephemeralKeyRing = created.ephemeralKeyRing;

        // Upload ONLY encrypted private-key backup, salt, KDF params, and public keys
        const kbRes = await fetch('/api/v1/auth/keys-backup', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${token}`,
          },
          body: JSON.stringify(created.backup),
        });
        if (!kbRes.ok) {
          throw new Error('Account created, but encrypted key backup could not be saved. Please try signing in.');
        }
      }

      writeDeviceHint({
        returning: true,
        lastMethod: 'email',
        rememberEmail,
        emailForMasking: normalizedEmail,
      });

      persistAndComplete({
        user: {
          id: userId,
          email: rawUser.email || normalizedEmail,
          displayName: validatedName || rawUser.displayName || normalizedEmail.split('@')[0],
          fullName: validatedName || undefined,
          ageRange: tab === 'signup' ? evaluatedAge.ageRange || undefined : undefined,
          emailVerified: true,
          role: rawUser.role || 'USER',
        },
        token,
        isNewUser: tab === 'signup',
        isNewDevice: Boolean(json.isNewDevice || json.data?.isNewDevice),
        onboardingCompleted: tab === 'signup' ? true : Boolean(json.onboardingCompleted || json.data?.onboardingCompleted),
        needsProfileSetup: false,
        emailVerified: true,
        requiresEmailVerification: false,
        inactivityTimeoutDays:
          json.inactivityTimeoutDays ||
          json.data?.inactivityTimeoutDays ||
          DEFAULT_INACTIVITY_TIMEOUT_DAYS,
        hasKeyBackup: tab === 'signup' ? true : Boolean(json.hasKeyBackup || json.data?.hasKeyBackup),
        keyBackup: createdBackup,
        unlockedSigningKey,
        ephemeralKeyRing,
      });
    } catch (err: any) {
      setErrorMsg(err?.message || 'Unable to authenticate. Please check your credentials.');
    } finally {
      setLoading(false);
    }
  };

  const handleSendOtp = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setInfoMsg(null);
    const cleanEmail = otpEmail.trim().toLowerCase();
    if (!cleanEmail || !cleanEmail.includes('@')) {
      setErrorMsg('Please enter a valid email address for your one-time code.');
      return;
    }
    setLoading(true);
    try {
      const res = await fetch('/api/v1/auth/otp/send', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: cleanEmail }),
      });
      const json = await safeReadJson(res);
      if (!res.ok || !json?.success) {
        throw new Error(json?.message || 'Could not send verification code.');
      }
      setOtpSent(true);
      setInfoMsg(
        json.demoOtp
          ? `Verification code ready (Dev code: ${json.demoOtp}). Enter the 6-digit code below.`
          : json.message || 'Verification code sent! Check your inbox.'
      );
    } catch (err: any) {
      setErrorMsg(err?.message || 'Failed to send verification code.');
    } finally {
      setLoading(false);
    }
  };

  const handleVerifyOtp = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setLoading(true);
    try {
      const res = await fetch('/api/v1/auth/otp/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: otpEmail.trim().toLowerCase(),
          otp: otpCode.trim(),
        }),
      });
      const json = await safeReadJson(res);
      if (!res.ok || !json?.success || !json?.token) {
        throw new Error(json?.message || 'Invalid or expired verification code.');
      }
      writeDeviceHint({
        returning: true,
        lastMethod: 'email',
        rememberEmail,
        emailForMasking: otpEmail.trim().toLowerCase(),
      });
      persistAndComplete({
        user: {
          id: json.user?.id || otpEmail.trim().toLowerCase(),
          email: json.user?.email || otpEmail.trim().toLowerCase(),
          role: json.user?.role || 'USER',
          emailVerified: true,
        },
        token: json.token,
        isNewUser: false,
        isNewDevice: false,
        onboardingCompleted: true,
        needsProfileSetup: false,
        emailVerified: true,
        requiresEmailVerification: false,
        inactivityTimeoutDays: DEFAULT_INACTIVITY_TIMEOUT_DAYS,
        hasKeyBackup: false,
        keyBackup: null,
        unlockedSigningKey: null,
        ephemeralKeyRing: null,
      });
    } catch (err: any) {
      setErrorMsg(err?.message || 'OTP verification failed.');
    } finally {
      setLoading(false);
    }
  };

  // Google New-User Completion & Encryption Passphrase Setup (Problem 1 & Problem 2)
  const handleCompleteProfileAndVault = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pendingContext) return;
    setErrorMsg(null);

    const nameCheck = validateFullName(fullName);
    if (!nameCheck.valid) {
      setErrorMsg(nameCheck.error || 'Please confirm your full name.');
      return;
    }

    const ageCheck = evaluateAgePrivacy(ageInput);
    if (!ageCheck.valid || !ageCheck.ageRange || ageCheck.blockedUnder13) {
      setErrorMsg(ageCheck.error || 'You must be at least 13 years old to continue.');
      return;
    }

    const passStrength = validateEncryptionPassphrase(vaultPassphrase);
    if (!passStrength.valid) {
      setErrorMsg(
        passStrength.feedback[0] ||
          'Encryption passphrase must be at least 12 characters or a 5-word passphrase.'
      );
      return;
    }

    if (vaultPassphrase !== vaultPassphraseConfirm) {
      setErrorMsg('Encryption passphrases do not match.');
      return;
    }

    if (!passphraseUnderstood) {
      setErrorMsg('Please check the confirmation that your passphrase can never be recovered.');
      return;
    }

    if (!termsAccepted) {
      setErrorMsg('Please accept the Terms of Service and Privacy Policy to continue.');
      return;
    }

    setLoading(true);
    try {
      void emitSafeAuthTelemetry('SIGNUP_STARTED', { method: 'google' });

      const localPassphrase = vaultPassphrase;
      setVaultPassphrase('');
      setVaultPassphraseConfirm('');

      const created = await createEncryptedCombinedKeyBackup(
        pendingContext.user.id,
        localPassphrase
      );

      await fetch('/api/v1/auth/keys-backup', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${pendingContext.token}`,
        },
        body: JSON.stringify(created.backup),
      }).catch(() => {});

      if (pendingContext.user.firebaseUid) {
        await saveSignupProfileToFirestore(pendingContext.user.firebaseUid, {
          email: pendingContext.user.email,
          fullName: nameCheck.trimmed,
          ageRange: ageCheck.ageRange,
          isMinor: ageCheck.isMinor,
          parentalConsentNoteShown: Boolean(ageCheck.parentalConsentNote),
          termsAcceptedAt: new Date().toISOString(),
          passphraseSet: true,
          authProvider: 'google',
        });
        await saveEncryptedKeyBackupToFirestore(
          pendingContext.user.firebaseUid,
          created.backup
        ).catch(() => {});
        await saveSmartSecuritySettingsToFirestore(pendingContext.user.firebaseUid, {
          keySetupCompleted: true,
        }).catch(() => {});
      }

      void emitSafeAuthTelemetry('SIGNUP_COMPLETED', {
        method: 'google',
        isMinor: ageCheck.isMinor,
      });

      persistAndComplete({
        ...pendingContext,
        user: {
          ...pendingContext.user,
          displayName: nameCheck.trimmed,
          fullName: nameCheck.trimmed,
          ageRange: ageCheck.ageRange,
        },
        onboardingCompleted: true,
        needsProfileSetup: false,
        hasKeyBackup: true,
        keyBackup: created.backup,
        unlockedSigningKey: created.unlockedSigningKey,
        ephemeralKeyRing: created.ephemeralKeyRing,
      });
    } catch (err: any) {
      setErrorMsg(err?.message || 'Could not initialize cryptographic key vault.');
    } finally {
      setLoading(false);
    }
  };

  if (step === 'verify_email' && pendingContext) {
    return (
      <div className="min-h-screen bg-mesh-subtle flex items-center justify-center p-4">
        <div className="w-full max-w-md rounded-3xl bg-[#FFFDF9] border border-[#E5DDD0] shadow-xl p-8 space-y-5">
          <button
            type="button"
            onClick={() => {
              if (onBack) {
                onBack();
              } else {
                setStep('auth');
                setErrorMsg(null);
              }
            }}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] hover:border-[#D9468F] text-xs font-semibold text-[#16161D] cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            Back to Sign In
          </button>
          <div className="flex items-center gap-3">
            <div className="w-11 h-11 rounded-2xl bg-[#FCECF4] text-[#B52A70] border border-[#F2C4DC] flex items-center justify-center">
              <Mail className="w-5 h-5" />
            </div>
            <div>
              <h1 className="text-xl font-display font-bold text-[#16161D]">Verify Your Email</h1>
              <p className="text-xs text-[#6F6C7A]">{pendingContext.user.email}</p>
            </div>
          </div>
          <p className="text-sm text-[#464451] leading-relaxed">
            Check your inbox for a verification link, then click below to continue into AegisNotify.
          </p>
          {infoMsg && (
            <div className="p-3 rounded-xl bg-emerald-50 border border-emerald-200 text-xs text-emerald-800">
              {infoMsg}
            </div>
          )}
          <div className="flex flex-col gap-2.5">
            <button
              type="button"
              onClick={async () => {
                if (auth.currentUser) {
                  await auth.currentUser.reload().catch(() => {});
                }
                persistAndComplete({
                  ...pendingContext,
                  emailVerified: true,
                  requiresEmailVerification: false,
                });
              }}
              className="w-full py-3 rounded-xl bg-[#16161D] text-[#FAF6F0] text-sm font-semibold hover:bg-[#2A2A35] cursor-pointer"
            >
              I Have Verified — Continue
            </button>
            <button
              type="button"
              onClick={async () => {
                if (auth.currentUser) {
                  await sendEmailVerification(auth.currentUser).catch(() => {});
                  setInfoMsg('Verification email resent.');
                }
              }}
              className="w-full py-2.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-xs font-semibold text-[#464451] hover:border-[#D9468F] cursor-pointer"
            >
              Resend Verification Email
            </button>
          </div>
        </div>
      </div>
    );
  }

  // Google Sign-Up Profile Confirmation + Encryption Passphrase Setup Step
  if (step === 'key_setup' && pendingContext) {
    const passStrength = validateEncryptionPassphrase(vaultPassphrase);
    const ageCheck = ageInput.trim() ? evaluateAgePrivacy(ageInput) : null;

    return (
      <div className="min-h-screen bg-mesh-subtle flex items-center justify-center p-4">
        <div className="w-full max-w-lg rounded-3xl bg-[#FFFDF9] border border-[#E5DDD0] shadow-xl p-7 space-y-5">
          <button
            type="button"
            onClick={() => {
              if (onBack) {
                onBack();
              } else {
                setStep('auth');
                setErrorMsg(null);
              }
            }}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] hover:border-[#D9468F] text-xs font-semibold text-[#16161D] cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            Back to Sign In
          </button>
          <div className="flex items-center gap-3">
            <div className="w-11 h-11 rounded-2xl bg-[#FCECF4] text-[#B52A70] border border-[#F2C4DC] flex items-center justify-center shrink-0">
              <KeyRound className="w-5 h-5" />
            </div>
            <div>
              <h1 className="text-xl font-display font-bold text-[#16161D]">
                Finish Account & Encryption Setup
              </h1>
              <p className="text-xs text-[#6F6C7A]">
                Confirm your name, age range, and local encryption passphrase before using encrypted features.
              </p>
            </div>
          </div>

          {errorMsg && (
            <div
              role="alert"
              className="p-3 rounded-xl bg-rose-50 border border-rose-200 text-xs text-rose-800 flex items-start gap-2"
            >
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{errorMsg}</span>
            </div>
          )}

          {infoMsg && (
            <div className="p-3 rounded-xl bg-emerald-50 border border-emerald-200 text-xs text-emerald-800 flex items-start gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{infoMsg}</span>
            </div>
          )}

          <form onSubmit={handleCompleteProfileAndVault} className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="sm:col-span-2">
                <label htmlFor="google-fullname" className="block text-xs font-semibold text-[#464451] mb-1.5">
                  Full Name
                </label>
                <input
                  id="google-fullname"
                  type="text"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Your full name"
                  required
                  className="w-full px-3.5 py-2.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-sm text-[#16161D] focus:outline-none focus:border-[#D9468F]"
                />
              </div>
              <div>
                <label htmlFor="google-age" className="block text-xs font-semibold text-[#464451] mb-1.5">
                  Age
                </label>
                <input
                  id="google-age"
                  type="number"
                  min={1}
                  max={120}
                  inputMode="numeric"
                  value={ageInput}
                  onChange={(e) => setAgeInput(e.target.value)}
                  placeholder="e.g. 22"
                  required
                  className="w-full px-3.5 py-2.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-sm text-[#16161D] focus:outline-none focus:border-[#D9468F]"
                />
              </div>
            </div>
            <p className="text-[11px] text-[#6F6C7A] -mt-2">
              Privacy protection: we store only your age range bucket (never your date of birth).
            </p>
            {ageCheck?.blockedUnder13 && (
              <div className="p-3 rounded-xl bg-rose-50 border border-rose-200 text-xs text-rose-800">
                {ageCheck.error}
              </div>
            )}
            {ageCheck?.parentalConsentNote && (
              <div className="p-3 rounded-xl bg-amber-50 border border-amber-200 text-xs text-amber-900">
                {ageCheck.parentalConsentNote}
              </div>
            )}

            <div className="p-4 rounded-2xl bg-[#FAF6F0] border border-[#E5DDD0] space-y-3">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <div>
                  <div className="text-xs font-bold text-[#16161D]">Encryption Passphrase</div>
                  <div className="text-[11px] text-[#6F6C7A]">
                    PBKDF2-SHA256 (600,000 iterations) + AES-256-GCM · Browser only
                  </div>
                </div>
                <button
                  type="button"
                  onClick={handleGeneratePassphrase}
                  className="px-2.5 py-1.5 rounded-lg bg-[#FFFDF9] border border-[#D8CEC0] hover:border-[#D9468F] text-[11px] font-semibold text-[#16161D] flex items-center gap-1 cursor-pointer"
                >
                  <Wand2 className="w-3.5 h-3.5 text-[#D9468F]" />
                  Generate passphrase
                </button>
              </div>

              <div>
                <label htmlFor="google-passphrase" className="block text-xs font-semibold text-[#464451] mb-1">
                  Passphrase (min. 12 chars or 5 random words)
                </label>
                <div className="relative">
                  <input
                    id="google-passphrase"
                    type={showVaultPassphrase ? 'text' : 'password'}
                    value={vaultPassphrase}
                    onChange={(e) => setVaultPassphrase(e.target.value)}
                    placeholder="e.g. cedar-lantern-quartz-harbor-velvet"
                    required
                    className="w-full pl-3.5 pr-10 py-2.5 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] text-sm text-[#16161D] focus:outline-none focus:border-[#D9468F]"
                  />
                  <button
                    type="button"
                    aria-label={showVaultPassphrase ? 'Hide encryption passphrase' : 'Show encryption passphrase'}
                    onClick={() => setShowVaultPassphrase((v) => !v)}
                    className="absolute right-3 top-2.5 text-[#6F6C7A] hover:text-[#16161D] cursor-pointer"
                  >
                    {showVaultPassphrase ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
                {vaultPassphrase.length > 0 && (
                  <>
                    <StrengthMeterBar score={passStrength.score} label={passStrength.label} />
                    {passStrength.feedback[0] && (
                      <p className="text-[11px] text-rose-700 mt-1">{passStrength.feedback[0]}</p>
                    )}
                  </>
                )}
              </div>

              <div>
                <label htmlFor="google-passphrase-confirm" className="block text-xs font-semibold text-[#464451] mb-1">
                  Confirm Encryption Passphrase
                </label>
                <input
                  id="google-passphrase-confirm"
                  type={showVaultPassphrase ? 'text' : 'password'}
                  value={vaultPassphraseConfirm}
                  onChange={(e) => setVaultPassphraseConfirm(e.target.value)}
                  placeholder="Re-enter encryption passphrase"
                  required
                  className="w-full px-3.5 py-2.5 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] text-sm text-[#16161D] focus:outline-none focus:border-[#D9468F]"
                />
              </div>

              {vaultPassphrase.length >= 12 && (
                <button
                  type="button"
                  onClick={() =>
                    handleDownloadRecoverySheet(
                      pendingContext.user.email || 'account',
                      fullName
                    )
                  }
                  className="w-full py-2 px-3 rounded-xl bg-[#FFFDF9] border border-[#D8CEC0] hover:border-[#D9468F] text-xs font-semibold text-[#16161D] flex items-center justify-center gap-1.5 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5 text-[#B52A70]" />
                  {recoveryDownloaded
                    ? 'Recovery Sheet Downloaded (Keep Offline)'
                    : 'Download One-Time Recovery Sheet'}
                </button>
              )}

              <div className="p-3 rounded-xl bg-amber-50 border border-amber-200 text-[11px] text-amber-950 flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-700" />
                <span>
                  <strong>Unrecoverable warning:</strong> Your encryption passphrase is never sent to our servers and can <strong>NEVER</strong> be recovered. If you forget it, old encrypted messages become permanently unreadable.
                </span>
              </div>

              <label className="flex items-start gap-2 text-xs text-[#464451] cursor-pointer">
                <input
                  type="checkbox"
                  checked={passphraseUnderstood}
                  onChange={(e) => setPassphraseUnderstood(e.target.checked)}
                  className="mt-0.5 rounded border-[#C9BFB0] accent-[#D9468F]"
                  required
                />
                <span>
                  I understand my encryption passphrase can never be recovered if lost.
                </span>
              </label>
            </div>

            <label className="flex items-start gap-2 text-xs text-[#464451] cursor-pointer">
              <input
                type="checkbox"
                checked={termsAccepted}
                onChange={(e) => setTermsAccepted(e.target.checked)}
                className="mt-0.5 rounded border-[#C9BFB0] accent-[#D9468F]"
                required
              />
              <span>
                I agree to the AegisNotify Terms of Service and Privacy Policy.
              </span>
            </label>

            <button
              type="submit"
              disabled={loading || Boolean(ageCheck?.blockedUnder13)}
              className="w-full py-3 rounded-xl bg-[#16161D] text-[#FAF6F0] text-sm font-semibold hover:bg-[#2A2A35] disabled:opacity-60 flex items-center justify-center gap-2 cursor-pointer"
            >
              {loading ? <RefreshCw className="w-4 h-4 animate-spin" /> : <ShieldCheck className="w-4 h-4" />}
              {loading ? 'Deriving Keys (600,000 PBKDF2)...' : 'Encrypt Keys & Enter Dashboard'}
            </button>
          </form>
        </div>
      </div>
    );
  }

  const pwStrength = tab === 'signup' ? validatePasswordStrength(password) : null;
  const passStrength =
    tab === 'signup' ? validateEncryptionPassphrase(vaultPassphrase, password) : null;
  const signupAgeEval = tab === 'signup' && ageInput.trim() ? evaluateAgePrivacy(ageInput) : null;

  return (
    <div className="min-h-screen bg-mesh-subtle bg-dot-grid flex items-center justify-center p-4 py-8">
      <div className="w-full max-w-lg rounded-3xl bg-[#FFFDF9] border border-[#E5DDD0] shadow-2xl overflow-hidden">
        <div className="px-7 pt-7 pb-5 border-b border-[#EFE8DC] bg-[#FAF6F0]/70">
          <div className="flex items-center gap-3">
            <div className="w-11 h-11 rounded-2xl bg-[#16161D] text-[#FAF6F0] flex items-center justify-center shadow-md">
              <AegisGlyphLogo className="w-6 h-6" />
            </div>
            <div>
              <h1 className="text-xl font-display font-bold text-[#16161D] tracking-tight">
                AegisNotify Engine
              </h1>
              <p className="text-xs text-[#6F6C7A]">
                Real-Time Notification Hub · WhatsApp, Gmail & Zero-Knowledge Vault
              </p>
            </div>
          </div>

          {deviceHint?.returning && deviceHint.maskedEmail && (
            <div className="mt-4 px-3 py-2 rounded-xl bg-[#FCECF4] border border-[#F2C4DC] flex items-center justify-between text-xs text-[#9A1E5B]">
              <span>Welcome back ({deviceHint.maskedEmail})</span>
              <button
                type="button"
                onClick={() => {
                  forgetDeviceHint();
                  setInfoMsg('Remembered device hint cleared.');
                }}
                className="underline font-semibold cursor-pointer"
              >
                Forget
              </button>
            </div>
          )}
        </div>

        <div className="p-6 sm:p-7 space-y-5">
          {/* Official Sign in with Google button (Popup + Redirect Fallback) */}
          <button
            type="button"
            onClick={() => void handleGoogleSignIn()}
            disabled={loading}
            className="w-full py-3 px-4 rounded-xl bg-white border border-[#DADCE0] hover:bg-[#F8F9FA] text-[#3C4043] text-sm font-medium shadow-xs flex items-center justify-center gap-3 transition-colors disabled:opacity-60 cursor-pointer"
          >
            <svg className="w-5 h-5 shrink-0" viewBox="0 0 48 48" aria-hidden="true">
              <path
                fill="#EA4335"
                d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"
              />
              <path
                fill="#4285F4"
                d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"
              />
              <path
                fill="#FBBC05"
                d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"
              />
              <path
                fill="#34A853"
                d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"
              />
            </svg>
            <span>Sign in with Google</span>
          </button>

          {googleErrorDetail && (
            <div
              role="alert"
              className="p-3.5 rounded-2xl bg-amber-50 border border-amber-300 text-xs text-amber-950 space-y-1.5"
            >
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <span className="font-bold flex items-center gap-1.5">
                  <ShieldAlert className="w-4 h-4 text-amber-700 shrink-0" />
                  {googleErrorDetail.title}
                </span>
                <code className="px-1.5 py-0.5 rounded bg-amber-100 font-mono text-[10px] text-amber-900">
                  {googleErrorDetail.code}
                </code>
              </div>
              <p>{googleErrorDetail.userMessage}</p>
              <p className="text-[11px] font-medium text-amber-900">
                <strong>How to fix:</strong> {googleErrorDetail.fixInstruction}
              </p>
            </div>
          )}

          <div className="relative flex items-center">
            <div className="flex-1 border-t border-[#E5DDD0]" />
            <span className="px-3 text-[11px] font-semibold uppercase tracking-wider text-[#6F6C7A]">
              or continue with email
            </span>
            <div className="flex-1 border-t border-[#E5DDD0]" />
          </div>

          {/* Auth Mode Tabs */}
          <div className="grid grid-cols-3 p-1 rounded-xl bg-[#F2ECE2] border border-[#E5DDD0]">
            {(['login', 'signup', 'otp'] as const).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => {
                  setTab(m);
                  setErrorMsg(null);
                  setGoogleErrorDetail(null);
                  setInfoMsg(null);
                }}
                className={`py-2 rounded-lg text-xs font-semibold transition-all cursor-pointer ${
                  tab === m
                    ? 'bg-[#FFFDF9] text-[#16161D] shadow-xs'
                    : 'text-[#6F6C7A] hover:text-[#16161D]'
                }`}
              >
                {m === 'login' ? 'Log In' : m === 'signup' ? 'Create Account' : 'Email OTP'}
              </button>
            ))}
          </div>

          {tab !== 'login' && (
            <button
              type="button"
              onClick={() => {
                if (tab === 'otp' && otpSent) {
                  setOtpSent(false);
                  setOtpCode('');
                } else {
                  setTab('login');
                }
                setErrorMsg(null);
                setInfoMsg(null);
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] hover:border-[#D9468F] text-xs font-semibold text-[#16161D] cursor-pointer"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              {tab === 'otp' && otpSent ? 'Back to Email Address' : 'Back to Log In'}
            </button>
          )}

          {errorMsg && !googleErrorDetail && (
            <div
              role="alert"
              className="p-3 rounded-xl bg-rose-50 border border-rose-200 text-xs text-rose-800 flex items-start gap-2"
            >
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{errorMsg}</span>
            </div>
          )}

          {infoMsg && (
            <div className="p-3 rounded-xl bg-emerald-50 border border-emerald-200 text-xs text-emerald-800 flex items-start gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{infoMsg}</span>
            </div>
          )}

          {tab === 'otp' ? (
            !otpSent ? (
              <form onSubmit={handleSendOtp} className="space-y-4">
                <div>
                  <label htmlFor="otp-email" className="block text-xs font-semibold text-[#464451] mb-1.5">
                    Email Address
                  </label>
                  <div className="relative">
                    <Smartphone className="w-4 h-4 text-[#6F6C7A] absolute left-3.5 top-3" />
                    <input
                      id="otp-email"
                      type="email"
                      value={otpEmail}
                      onChange={(e) => setOtpEmail(e.target.value)}
                      placeholder="you@example.com"
                      required
                      className="w-full pl-10 pr-3.5 py-2.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-sm text-[#16161D] focus:outline-none focus:border-[#D9468F]"
                    />
                  </div>
                </div>
                <button
                  type="submit"
                  disabled={loading}
                  className="w-full py-3 rounded-xl bg-[#16161D] text-[#FAF6F0] text-sm font-semibold hover:bg-[#2A2A35] disabled:opacity-60 flex items-center justify-center gap-2 cursor-pointer"
                >
                  {loading ? 'Sending...' : 'Send 6-Digit Code'}
                  <ArrowRight className="w-4 h-4" />
                </button>
              </form>
            ) : (
              <form onSubmit={handleVerifyOtp} className="space-y-4">
                <div>
                  <label htmlFor="otp-code" className="block text-xs font-semibold text-[#464451] mb-1.5">
                    6-Digit Verification Code
                  </label>
                  <input
                    id="otp-code"
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    value={otpCode}
                    onChange={(e) => setOtpCode(e.target.value.replace(/\D/g, ''))}
                    placeholder="123456"
                    required
                    className="w-full px-3.5 py-2.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-center font-mono-tech text-lg tracking-widest text-[#16161D] focus:outline-none focus:border-[#D9468F]"
                  />
                </div>
                <button
                  type="submit"
                  disabled={loading}
                  className="w-full py-3 rounded-xl bg-[#D9468F] text-white text-sm font-semibold hover:bg-[#B52A70] disabled:opacity-60 cursor-pointer"
                >
                  {loading ? 'Verifying...' : 'Verify & Sign In'}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setOtpSent(false);
                    setOtpCode('');
                  }}
                  className="w-full text-xs font-semibold text-[#6F6C7A] hover:text-[#16161D] cursor-pointer"
                >
                  Use a different email
                </button>
              </form>
            )
          ) : (
            <form onSubmit={handleEmailPasswordSubmit} className="space-y-4">
              {tab === 'signup' && (
                <>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    <div className="sm:col-span-2">
                      <label htmlFor="signup-fullname" className="block text-xs font-semibold text-[#464451] mb-1.5">
                        Full Name
                      </label>
                      <div className="relative">
                        <User className="w-4 h-4 text-[#6F6C7A] absolute left-3.5 top-3" />
                        <input
                          id="signup-fullname"
                          type="text"
                          autoComplete="name"
                          value={fullName}
                          onChange={(e) => setFullName(e.target.value)}
                          placeholder="e.g. Tushar Attri"
                          required
                          className="w-full pl-10 pr-3.5 py-2.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-sm text-[#16161D] focus:outline-none focus:border-[#D9468F]"
                        />
                      </div>
                    </div>
                    <div>
                      <label htmlFor="signup-age" className="block text-xs font-semibold text-[#464451] mb-1.5">
                        Age
                      </label>
                      <div className="relative">
                        <Calendar className="w-4 h-4 text-[#6F6C7A] absolute left-3 top-3" />
                        <input
                          id="signup-age"
                          type="number"
                          min={1}
                          max={120}
                          inputMode="numeric"
                          value={ageInput}
                          onChange={(e) => setAgeInput(e.target.value)}
                          placeholder="21"
                          required
                          className="w-full pl-9 pr-3 py-2.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-sm text-[#16161D] focus:outline-none focus:border-[#D9468F]"
                        />
                      </div>
                    </div>
                  </div>
                  <p className="text-[11px] text-[#6F6C7A] -mt-2">
                    Privacy-first: we store only your age range bucket (never your exact birth date).
                  </p>
                  {signupAgeEval?.blockedUnder13 && (
                    <div
                      role="alert"
                      className="p-3 rounded-xl bg-rose-50 border border-rose-200 text-xs text-rose-800"
                    >
                      {signupAgeEval.error}
                    </div>
                  )}
                  {signupAgeEval?.parentalConsentNote && (
                    <div className="p-3 rounded-xl bg-amber-50 border border-amber-200 text-xs text-amber-900">
                      {signupAgeEval.parentalConsentNote}
                    </div>
                  )}
                </>
              )}

              <div>
                <label htmlFor="auth-email" className="block text-xs font-semibold text-[#464451] mb-1.5">
                  Email Address
                </label>
                <div className="relative">
                  <Mail className="w-4 h-4 text-[#6F6C7A] absolute left-3.5 top-3" />
                  <input
                    id="auth-email"
                    type="email"
                    autoComplete="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="you@example.com"
                    required
                    className="w-full pl-10 pr-3.5 py-2.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-sm text-[#16161D] focus:outline-none focus:border-[#D9468F]"
                  />
                </div>
              </div>

              <div>
                <label htmlFor="auth-password" className="block text-xs font-semibold text-[#464451] mb-1.5">
                  {tab === 'signup' ? 'Login Password' : 'Password'}
                </label>
                <div className="relative">
                  <Lock className="w-4 h-4 text-[#6F6C7A] absolute left-3.5 top-3" />
                  <input
                    id="auth-password"
                    type={showPassword ? 'text' : 'password'}
                    autoComplete={tab === 'signup' ? 'new-password' : 'current-password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={tab === 'signup' ? 'Min. 10 chars (Aa1!)' : 'Enter your password'}
                    required
                    className="w-full pl-10 pr-10 py-2.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-sm text-[#16161D] focus:outline-none focus:border-[#D9468F]"
                  />
                  <button
                    type="button"
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    onClick={() => setShowPassword((prev) => !prev)}
                    className="absolute right-3 top-2.5 text-[#6F6C7A] hover:text-[#16161D] cursor-pointer"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
                {pwStrength && password.length > 0 && (
                  <>
                    <StrengthMeterBar
                      score={pwStrength.score}
                      label={
                        pwStrength.score >= 4
                          ? 'Very Strong'
                          : pwStrength.score === 3
                          ? 'Strong'
                          : pwStrength.score === 2
                          ? 'Fair'
                          : 'Weak'
                      }
                    />
                    {pwStrength.feedback[0] && (
                      <p className="text-[11px] text-rose-700 mt-0.5">{pwStrength.feedback[0]}</p>
                    )}
                  </>
                )}
              </div>

              {tab === 'signup' && (
                <>
                  <div>
                    <label htmlFor="auth-password-confirm" className="block text-xs font-semibold text-[#464451] mb-1.5">
                      Confirm Login Password
                    </label>
                    <input
                      id="auth-password-confirm"
                      type={showPassword ? 'text' : 'password'}
                      autoComplete="new-password"
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder="Re-enter your login password"
                      required
                      className="w-full px-3.5 py-2.5 rounded-xl bg-[#FAF6F0] border border-[#E5DDD0] text-sm text-[#16161D] focus:outline-none focus:border-[#D9468F]"
                    />
                  </div>

                  {/* Separate Zero-Knowledge Encryption Passphrase Block */}
                  <div className="p-4 rounded-2xl bg-[#FAF6F0] border border-[#E5DDD0] space-y-3">
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <div>
                        <div className="text-xs font-bold text-[#16161D] flex items-center gap-1.5">
                          <KeyRound className="w-3.5 h-3.5 text-[#B52A70]" />
                          Encryption Passphrase (Separate from Login)
                        </div>
                        <div className="text-[11px] text-[#6F6C7A]">
                          Encrypts your Ed25519 + ECDH private keys in browser (PBKDF2 600,000 + AES-256-GCM)
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={handleGeneratePassphrase}
                        className="px-2.5 py-1.5 rounded-lg bg-[#FFFDF9] border border-[#D8CEC0] hover:border-[#D9468F] text-[11px] font-semibold text-[#16161D] flex items-center gap-1 cursor-pointer"
                      >
                        <Wand2 className="w-3.5 h-3.5 text-[#D9468F]" />
                        Generate for me
                      </button>
                    </div>

                    <div>
                      <label htmlFor="signup-passphrase" className="block text-xs font-semibold text-[#464451] mb-1">
                        Encryption Passphrase (12+ chars or 5 words)
                      </label>
                      <div className="relative">
                        <input
                          id="signup-passphrase"
                          type={showVaultPassphrase ? 'text' : 'password'}
                          autoComplete="off"
                          value={vaultPassphrase}
                          onChange={(e) => setVaultPassphrase(e.target.value)}
                          placeholder="e.g. cedar-lantern-quartz-harbor-velvet"
                          required
                          className="w-full pl-3.5 pr-10 py-2.5 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] text-sm text-[#16161D] focus:outline-none focus:border-[#D9468F]"
                        />
                        <button
                          type="button"
                          aria-label={showVaultPassphrase ? 'Hide passphrase' : 'Show passphrase'}
                          onClick={() => setShowVaultPassphrase((v) => !v)}
                          className="absolute right-3 top-2.5 text-[#6F6C7A] hover:text-[#16161D] cursor-pointer"
                        >
                          {showVaultPassphrase ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                        </button>
                      </div>
                      {passStrength && vaultPassphrase.length > 0 && (
                        <>
                          <StrengthMeterBar score={passStrength.score} label={passStrength.label} />
                          {passStrength.feedback[0] && (
                            <p className="text-[11px] text-rose-700 mt-0.5">{passStrength.feedback[0]}</p>
                          )}
                        </>
                      )}
                    </div>

                    <div>
                      <label htmlFor="signup-passphrase-confirm" className="block text-xs font-semibold text-[#464451] mb-1">
                        Confirm Encryption Passphrase
                      </label>
                      <input
                        id="signup-passphrase-confirm"
                        type={showVaultPassphrase ? 'text' : 'password'}
                        autoComplete="off"
                        value={vaultPassphraseConfirm}
                        onChange={(e) => setVaultPassphraseConfirm(e.target.value)}
                        placeholder="Re-enter your encryption passphrase"
                        required
                        className="w-full px-3.5 py-2.5 rounded-xl bg-[#FFFDF9] border border-[#E5DDD0] text-sm text-[#16161D] focus:outline-none focus:border-[#D9468F]"
                      />
                    </div>

                    {vaultPassphrase.length >= 12 && (
                      <button
                        type="button"
                        onClick={() => handleDownloadRecoverySheet(email.trim() || 'new-account', fullName)}
                        className="w-full py-2 px-3 rounded-xl bg-[#FFFDF9] border border-[#D8CEC0] hover:border-[#D9468F] text-xs font-semibold text-[#16161D] flex items-center justify-center gap-1.5 cursor-pointer"
                      >
                        <Download className="w-3.5 h-3.5 text-[#B52A70]" />
                        {recoveryDownloaded
                          ? 'Recovery Sheet Downloaded (Keep Offline)'
                          : 'Download One-Time Recovery Sheet'}
                      </button>
                    )}

                    <div className="p-2.5 rounded-xl bg-amber-50 border border-amber-200 text-[11px] text-amber-950 flex items-start gap-2">
                      <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-700" />
                      <span>
                        <strong>Never recoverable:</strong> Your passphrase never leaves this browser. If you forget it, it can <strong>NEVER</strong> be recovered and older encrypted messages become permanently unreadable.
                      </span>
                    </div>

                    <label className="flex items-start gap-2 text-xs text-[#464451] cursor-pointer">
                      <input
                        id="signup-passphrase-understood"
                        type="checkbox"
                        checked={passphraseUnderstood}
                        onChange={(e) => setPassphraseUnderstood(e.target.checked)}
                        className="mt-0.5 rounded border-[#C9BFB0] accent-[#D9468F]"
                        required
                      />
                      <span>
                        I understand my encryption passphrase can never be recovered if forgotten.
                      </span>
                    </label>
                  </div>

                  <label className="flex items-start gap-2 text-xs text-[#464451] cursor-pointer">
                    <input
                      id="signup-terms"
                      type="checkbox"
                      checked={termsAccepted}
                      onChange={(e) => setTermsAccepted(e.target.checked)}
                      className="mt-0.5 rounded border-[#C9BFB0] accent-[#D9468F]"
                      required
                    />
                    <span>
                      I agree to the AegisNotify Terms of Service and Privacy Policy.
                    </span>
                  </label>
                </>
              )}

              <div className="flex items-center justify-between text-xs text-[#6F6C7A]">
                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={keepSignedIn}
                    onChange={(e) => setKeepSignedIn(e.target.checked)}
                    className="rounded border-[#C9BFB0] accent-[#D9468F]"
                  />
                  Keep signed in
                </label>
                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={rememberEmail}
                    onChange={(e) => setRememberEmail(e.target.checked)}
                    className="rounded border-[#C9BFB0] accent-[#D9468F]"
                  />
                  Remember device
                </label>
              </div>

              <button
                type="submit"
                disabled={loading || Boolean(signupAgeEval?.blockedUnder13)}
                className="w-full py-3 rounded-xl bg-[#16161D] text-[#FAF6F0] text-sm font-semibold hover:bg-[#2A2A35] disabled:opacity-60 flex items-center justify-center gap-2 transition-colors cursor-pointer"
              >
                {loading ? (
                  <RefreshCw className="w-4 h-4 animate-spin" />
                ) : (
                  <ArrowRight className="w-4 h-4" />
                )}
                {loading
                  ? tab === 'signup'
                    ? 'Creating Encrypted Account...'
                    : 'Signing In...'
                  : tab === 'signup'
                  ? 'Create Account & Encrypt Vault'
                  : 'Sign In to Dashboard'}
              </button>
            </form>
          )}

          {/* Safe Diagnostics Panel on Auth screen for inspecting Firebase/OAuth error codes */}
          <div className="pt-2">
            <SafeDiagnosticsPanel defaultOpen={false} />
          </div>
        </div>
      </div>
    </div>
  );
}
