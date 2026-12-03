import { z } from 'zod';
import { authenticateUserRequest } from '../../../../../lib/auth/requestAuth.js';
import { APP_CATALOG_BY_ID } from '../../../../../data/appCatalog.js';
import {
  getConnectionById,
  incrementConnectionReceived,
} from '../../../../../lib/integrations/connectionsStore.js';
import { classifyRealtimeMessagePriority } from '../../../../../lib/integrations/realtimeHelpers.js';
import { emitRealtimeAppAlert } from '../../../../../lib/integrations/realtimeIngestHelper.js';

const TestAlertSchema = z.object({
  connectionId: z.string().min(1).max(120).optional(),
  appId: z.string().min(1).max(64),
  title: z.string().trim().max(120).optional(),
  message: z.string().trim().max(420).optional(),
  priority: z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).optional(),
});

export async function POST(request: Request) {
  const auth = authenticateUserRequest(request);
  if (!auth.ok || !auth.user) {
    return auth.response!;
  }

  const rawBody = await request.json().catch(() => null);
  const parsed = TestAlertSchema.safeParse(rawBody);
  if (!parsed.success) {
    return Response.json(
      { success: false, message: parsed.error.issues[0]?.message || 'Invalid test alert request.' },
      { status: 400 }
    );
  }

  const userId = auth.user.userId;
  const { connectionId, appId, title, message, priority: requestedPriority } = parsed.data;
  const catalogApp = APP_CATALOG_BY_ID[appId];
  if (!catalogApp) {
    return Response.json(
      { success: false, message: 'App not found in AegisNotify catalog.' },
      { status: 404 }
    );
  }

  if (connectionId) {
    const conn = getConnectionById(connectionId);
    if (!conn || conn.userId !== userId) {
      return Response.json(
        { success: false, message: 'Connection not found for your account.' },
        { status: 404 }
      );
    }
    incrementConnectionReceived(conn.id);
  }

  const alertTitle = title || `${catalogApp.name} · Live Alert`;
  const alertBody =
    message ||
    `Real-time connection verified for ${catalogApp.name}. Incoming alerts are streaming to your AegisNotify dashboard.`;
  const notificationId = `live_${catalogApp.id}_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
  const fallbackPriority =
    requestedPriority || classifyRealtimeMessagePriority(`${alertTitle} ${alertBody}`);

  const emitted = await emitRealtimeAppAlert({
    userId,
    notificationId,
    eventType: `${catalogApp.id.toUpperCase().replace(/-/g, '_')}_LIVE_ALERT`,
    appId: catalogApp.id,
    appName: catalogApp.name,
    title: alertTitle,
    body: alertBody,
    sender: catalogApp.name,
    fallbackPriority,
    channelTag: 'APP_CATALOG_LIVE',
    extraMetadata: {
      connectionId: connectionId || null,
    },
  });

  return Response.json({
    success: true,
    message: `Live test alert sent from ${catalogApp.name} and streamed to your feed.`,
    data: {
      notificationId: emitted.notificationId,
      priority: emitted.priority,
      dispatchScore: emitted.dispatchScore,
      appId: catalogApp.id,
    },
  });
}
