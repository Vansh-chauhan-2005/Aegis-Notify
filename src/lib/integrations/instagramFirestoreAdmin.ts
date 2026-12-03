/**
 * Optional server-side Firebase Admin Firestore adapter for Instagram collections:
 *   users/{uid}/instagramMessages/{mid}
 *   users/{uid}/instagramThreads/{senderId}
 *   users/{uid}/instagramSenders/{senderId}
 *
 * Initializes safely using either FIREBASE_SERVICE_ACCOUNT_JSON or GCP Application Default Credentials
 * against the projectId in firebase-applet-config.json.
 * Never crashes server startup if credentials/IAM are not yet granted; reports clear status instead.
 */

import fs from 'fs';
import path from 'path';
import { getApps, initializeApp, cert, type App } from 'firebase-admin/app';
import { getFirestore, type Firestore } from 'firebase-admin/firestore';

export interface FirestoreAdminStatus {
  ready: boolean;
  projectId: string | null;
  credentialSource: 'service_account_env' | 'adc' | 'unavailable';
  reason?: string;
}

let cachedDb: Firestore | null = null;
let initialized = false;
let adminStatus: FirestoreAdminStatus = {
  ready: false,
  projectId: null,
  credentialSource: 'unavailable',
  reason: 'Not initialized yet.',
};

function readProjectIdFromAppletConfig(): string | null {
  try {
    const cfgPath = path.join(process.cwd(), 'firebase-applet-config.json');
    if (!fs.existsSync(cfgPath)) return null;
    const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    return typeof parsed?.projectId === 'string' && parsed.projectId.trim()
      ? parsed.projectId.trim()
      : null;
  } catch {
    return null;
  }
}

function getAdminFirestore(): Firestore | null {
  if (initialized) return cachedDb;
  initialized = true;

  const projectId =
    (process.env.FIREBASE_PROJECT_ID || '').trim() || readProjectIdFromAppletConfig();

  if (!projectId) {
    adminStatus = {
      ready: false,
      projectId: null,
      credentialSource: 'unavailable',
      reason: 'No Firebase projectId found in firebase-applet-config.json or FIREBASE_PROJECT_ID.',
    };
    return null;
  }

  try {
    let adminApp: App;
    const existing = getApps();
    if (existing.length > 0) {
      adminApp = existing[0];
      adminStatus = {
        ready: true,
        projectId,
        credentialSource: process.env.FIREBASE_SERVICE_ACCOUNT_JSON ? 'service_account_env' : 'adc',
      };
    } else {
      const saJson = (process.env.FIREBASE_SERVICE_ACCOUNT_JSON || '').trim();
      if (saJson) {
        const parsedSa = JSON.parse(saJson);
        adminApp = initializeApp({
          credential: cert(parsedSa),
          projectId: parsedSa.project_id || projectId,
        });
        adminStatus = {
          ready: true,
          projectId: parsedSa.project_id || projectId,
          credentialSource: 'service_account_env',
        };
      } else {
        // Attempt Application Default Credentials (Cloud Run / GCE metadata)
        adminApp = initializeApp({ projectId });
        adminStatus = {
          ready: true,
          projectId,
          credentialSource: 'adc',
        };
      }
    }

    cachedDb = getFirestore(adminApp);
    return cachedDb;
  } catch (err: any) {
    adminStatus = {
      ready: false,
      projectId,
      credentialSource: 'unavailable',
      reason:
        err?.message ||
        'Firebase Admin SDK credentials are not available in this environment. Using encrypted server-side storage fallback.',
    };
    cachedDb = null;
    return null;
  }
}

export function getInstagramFirestoreAdminStatus(): FirestoreAdminStatus {
  getAdminFirestore();
  return { ...adminStatus };
}

function markAdminError(err: any): void {
  const code = String(err?.code || '');
  const msg = String(err?.message || '');
  if (
    code === '7' ||
    code === 'permission-denied' ||
    msg.includes('PERMISSION_DENIED') ||
    msg.includes('Could not load the default credentials') ||
    msg.includes('UNAUTHENTICATED')
  ) {
    adminStatus = {
      ...adminStatus,
      ready: false,
      reason:
        'Firestore Admin writes require IAM Cloud Datastore User access on the runtime service account or FIREBASE_SERVICE_ACCOUNT_JSON. Encrypted local server storage remains active.',
    };
  }
}

function sanitizeDocId(id: string): string {
  return String(id || '')
    .replace(/[^a-zA-Z0-9_\-.]/g, '_')
    .slice(0, 128);
}

export async function mirrorInstagramMessageToFirestore(
  uid: string,
  mid: string,
  payload: Record<string, unknown>
): Promise<boolean> {
  const db = getAdminFirestore();
  if (!db || !adminStatus.ready || !uid || !mid) return false;
  try {
    await db
      .collection('users')
      .doc(sanitizeDocId(uid))
      .collection('instagramMessages')
      .doc(sanitizeDocId(mid))
      .set(payload, { merge: false });
    return true;
  } catch (err) {
    markAdminError(err);
    return false;
  }
}

export async function mirrorInstagramThreadToFirestore(
  uid: string,
  senderId: string,
  payload: Record<string, unknown>
): Promise<boolean> {
  const db = getAdminFirestore();
  if (!db || !adminStatus.ready || !uid || !senderId) return false;
  try {
    await db
      .collection('users')
      .doc(sanitizeDocId(uid))
      .collection('instagramThreads')
      .doc(sanitizeDocId(senderId))
      .set(payload, { merge: true });
    return true;
  } catch (err) {
    markAdminError(err);
    return false;
  }
}

export async function mirrorInstagramSenderToFirestore(
  uid: string,
  senderId: string,
  payload: Record<string, unknown>
): Promise<boolean> {
  const db = getAdminFirestore();
  if (!db || !adminStatus.ready || !uid || !senderId) return false;
  try {
    await db
      .collection('users')
      .doc(sanitizeDocId(uid))
      .collection('instagramSenders')
      .doc(sanitizeDocId(senderId))
      .set(payload, { merge: true });
    return true;
  } catch (err) {
    markAdminError(err);
    return false;
  }
}

export async function deleteInstagramSenderFromFirestore(
  uid: string,
  senderId: string
): Promise<boolean> {
  const db = getAdminFirestore();
  if (!db || !adminStatus.ready || !uid || !senderId) return false;
  try {
    await db
      .collection('users')
      .doc(sanitizeDocId(uid))
      .collection('instagramSenders')
      .doc(sanitizeDocId(senderId))
      .delete();
    return true;
  } catch (err) {
    markAdminError(err);
    return false;
  }
}

export async function deleteExpiredInstagramDocsFromFirestore(
  uid: string,
  cutoffIso: string
): Promise<number> {
  const db = getAdminFirestore();
  if (!db || !adminStatus.ready || !uid) return 0;
  try {
    const snap = await db
      .collection('users')
      .doc(sanitizeDocId(uid))
      .collection('instagramMessages')
      .where('expiresAt', '<=', cutoffIso)
      .limit(200)
      .get();
    if (snap.empty) return 0;
    const batch = db.batch();
    for (const docSnap of snap.docs) {
      batch.delete(docSnap.ref);
    }
    await batch.commit();
    return snap.size;
  } catch (err) {
    markAdminError(err);
    return 0;
  }
}

export async function deleteAllInstagramUserDocsFromFirestore(uid: string): Promise<boolean> {
  const db = getAdminFirestore();
  if (!db || !adminStatus.ready || !uid) return false;
  try {
    const userDoc = db.collection('users').doc(sanitizeDocId(uid));
    for (const sub of ['instagramMessages', 'instagramThreads', 'instagramSenders']) {
      const snap = await userDoc.collection(sub).limit(400).get();
      if (!snap.empty) {
        const batch = db.batch();
        for (const d of snap.docs) {
          batch.delete(d.ref);
        }
        await batch.commit();
      }
    }
    return true;
  } catch (err) {
    markAdminError(err);
    return false;
  }
}
