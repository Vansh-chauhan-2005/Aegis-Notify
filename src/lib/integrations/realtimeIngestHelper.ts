import { dispatchPrimaryWebSocket } from '../queue/worker.js';
import { inMemoryNotificationLogs } from '../../models/NotificationLog.js';
import { signPayload, getServerKeyPair } from '../crypto/ed25519.js';
import { createServerAttestedEnvelope } from '../provenance/serverCrypto.js';
import { getUserPriorityModelState, scoreForUser } from '../priority/store.js';
import {
  computeTextImportanceScore,
  extractFeaturesFromContent,
} from '../priority/features.js';
import { toLegacyNotificationPriority } from '../priority/math.js';

export interface EmitRealtimeAppAlertInput {
  userId: string;
  notificationId: string;
  eventType: string;
  appId: string;
  appName: string;
  title: string;
  body: string;
  sender: string;
  fallbackPriority: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  channelTag: string;
  extraMetadata?: Record<string, unknown>;
  createdAt?: Date;
}

/**
 * Unified server-side pipeline that scores, signs, attests, persists in memory,
 * and broadcasts a real-time alert over WebSocket to the user's active dashboard.
 */
export async function emitRealtimeAppAlert(input: EmitRealtimeAppAlertInput): Promise<{
  notificationId: string;
  priority: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  dispatchScore: number;
}> {
  const fullText = `${input.title}: ${input.body}`;
  let priority = input.fallbackPriority;
  let dispatchScore =
    priority === 'CRITICAL' ? 0.93 : priority === 'HIGH' ? 0.77 : priority === 'MEDIUM' ? 0.52 : 0.24;
  let priorityEnginePayload: any = null;

  try {
    const userModelState = getUserPriorityModelState(input.userId);
    const textAnalysis = computeTextImportanceScore(fullText, userModelState.urgentKeywords);
    const priorityFeatures = extractFeaturesFromContent({
      plaintextInMemory: fullText,
      precomputedTextScore: textAnalysis.textScore,
      category: textAnalysis.detectedCategory,
      source: input.appId,
      provenanceTrustScore: 0.75,
      sourceReliability: userModelState.sourceReliability[input.appId] ?? 0.8,
      elapsedSeconds: 0,
      isAcked: false,
      repeatCount: 1,
      userAffinity: 0.7,
      senderClaimedPriority: input.fallbackPriority,
      urgentKeywords: userModelState.urgentKeywords,
      quietHours: userModelState.quietHours,
    });

    const breakdown = scoreForUser({
      userId: input.userId,
      features: priorityFeatures,
      source: input.appId,
      ruleContext: {
        isSecurityAlert: textAnalysis.detectedCategory === 'security',
        isProvenanceVerified: true,
        isPromo: textAnalysis.detectedCategory === 'promo',
        senderTrust: 0.75,
        source: input.appId,
      },
    });

    priorityEnginePayload = breakdown;
    dispatchScore = Number(breakdown.p.toFixed(4));
    const mapped = toLegacyNotificationPriority(breakdown.label);
    if (priority === 'MEDIUM' || mapped === 'CRITICAL') {
      priority = mapped;
    }
  } catch {
    // Keep heuristic fallback if priority model is unavailable
  }

  let provenanceEnvelope: any = null;
  try {
    provenanceEnvelope = await createServerAttestedEnvelope({
      messageId: input.notificationId,
      senderId: `${input.appId}:${input.sender.slice(0, 48)}`,
      recipientId: input.userId,
      source: input.appId,
      priority,
      ciphertextOrDigestInput: fullText,
      role: 'GATEWAY',
      signedPriorityLabel: priorityEnginePayload?.label,
    });
  } catch {
    // Non-fatal
  }

  const { privateKey } = getServerKeyPair();
  const signature = signPayload(
    {
      notificationId: input.notificationId,
      userId: input.userId,
      eventType: input.eventType,
      appId: input.appId,
      dispatchScore,
      createdAt: (input.createdAt || new Date()).toISOString(),
    },
    privateKey
  );

  const sanitizedPayload = {
    title: input.title,
    body: input.body,
    sender: input.sender,
    appId: input.appId,
    appName: input.appName,
  };

  const metadata = {
    sourceAppId: input.appId,
    sourceAppName: input.appName,
    channel: input.channelTag,
    title: input.title,
    priorityEngine: priorityEnginePayload,
    ...(input.extraMetadata || {}),
  };

  inMemoryNotificationLogs.unshift({
    _id: input.notificationId,
    notificationId: input.notificationId,
    userId: input.userId,
    eventType: input.eventType,
    rawText: fullText,
    dispatchScore,
    priority,
    status: 'SENT_PRIMARY',
    signature,
    channelsUsed: ['WEBSOCKET'],
    sanitizedPayload,
    metadata,
    provenanceEnvelope,
    createdAt: input.createdAt || new Date(),
  } as any);

  if (inMemoryNotificationLogs.length > 500) {
    inMemoryNotificationLogs.length = 500;
  }

  await dispatchPrimaryWebSocket({
    notificationId: input.notificationId,
    userId: input.userId,
    eventType: input.eventType,
    rawText: fullText,
    dispatchScore,
    priority,
    signature,
    sanitizedPayload,
    metadata,
    provenanceEnvelope,
    priorityEngine: priorityEnginePayload,
    channelsUsed: ['WEBSOCKET'],
  });

  return {
    notificationId: input.notificationId,
    priority,
    dispatchScore,
  };
}
