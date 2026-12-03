import { z } from 'zod';
import { authenticateUserRequest } from '../../../../../lib/auth/requestAuth.js';
import {
  getWhatsappDirectSnapshot,
  startWhatsappDirectSession,
  disconnectWhatsappDirectSession,
  setWhatsappAutoSync,
  sendDirectWhatsappMessage,
  ingestWhatsappMessageIntoAegis,
} from '../../../../../lib/integrations/whatsappDirectService.js';
import { classifyRealtimeMessagePriority } from '../../../../../lib/integrations/realtimeHelpers.js';

const ActionSchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('connect_qr'),
    resetAuth: z.boolean().optional().default(false),
  }),
  z.object({
    action: z.literal('connect_pairing'),
    phoneNumber: z.string().min(8).max(24),
    resetAuth: z.boolean().optional().default(true),
  }),
  z.object({
    action: z.literal('disconnect'),
  }),
  z.object({
    action: z.literal('toggle_autosync'),
    enabled: z.boolean(),
  }),
  z.object({
    action: z.literal('send_message'),
    recipientPhone: z.string().min(8).max(24),
    text: z.string().trim().min(1).max(1000),
  }),
  z.object({
    action: z.literal('test_sync'),
    senderName: z.string().trim().max(60).optional(),
    text: z.string().trim().max(420).optional(),
  }),
]);

export async function GET(request: Request) {
  const auth = authenticateUserRequest(request);
  if (!auth.ok || !auth.user) {
    return auth.response!;
  }

  try {
    const snapshot = getWhatsappDirectSnapshot(auth.user.userId);
    return Response.json({
      success: true,
      message: 'WhatsApp direct status loaded.',
      data: snapshot,
    });
  } catch (err: any) {
    return Response.json(
      {
        success: false,
        message: err?.message || 'Unable to load WhatsApp direct status.',
      },
      { status: 500 }
    );
  }
}

export async function POST(request: Request) {
  const auth = authenticateUserRequest(request);
  if (!auth.ok || !auth.user) {
    return auth.response!;
  }

  const rawBody = await request.json().catch(() => null);
  const parsed = ActionSchema.safeParse(rawBody);
  if (!parsed.success) {
    return Response.json(
      {
        success: false,
        message: parsed.error.issues[0]?.message || 'Invalid WhatsApp direct request.',
      },
      { status: 400 }
    );
  }

  const userId = auth.user.userId;
  const body = parsed.data;

  try {
    if (body.action === 'connect_qr') {
      const snapshot = await startWhatsappDirectSession(userId, {
        mode: 'qr',
        resetAuth: body.resetAuth,
      });
      return Response.json({
        success: true,
        message:
          snapshot.status === 'connected'
            ? 'WhatsApp is already linked and syncing in real time.'
            : snapshot.status === 'qr_ready'
            ? 'Scan this QR code in WhatsApp → Linked Devices → Link a Device.'
            : 'Connecting to WhatsApp Web to generate your QR code...',
        data: snapshot,
      });
    }

    if (body.action === 'connect_pairing') {
      const snapshot = await startWhatsappDirectSession(userId, {
        mode: 'pairing',
        phoneNumber: body.phoneNumber,
        resetAuth: body.resetAuth,
      });
      return Response.json({
        success: true,
        message: snapshot.pairingCode
          ? `Enter code ${snapshot.pairingCode} in WhatsApp → Linked Devices → Link with phone number.`
          : 'Requesting your 8-digit WhatsApp pairing code...',
        data: snapshot,
      });
    }

    if (body.action === 'disconnect') {
      const snapshot = await disconnectWhatsappDirectSession(userId);
      return Response.json({
        success: true,
        message: 'WhatsApp disconnected and local device credentials cleared.',
        data: snapshot,
      });
    }

    if (body.action === 'toggle_autosync') {
      const snapshot = setWhatsappAutoSync(userId, body.enabled);
      return Response.json({
        success: true,
        message: body.enabled
          ? 'Automated WhatsApp message syncing enabled.'
          : 'Automated WhatsApp message syncing paused.',
        data: snapshot,
      });
    }

    if (body.action === 'send_message') {
      const result = await sendDirectWhatsappMessage(userId, body.recipientPhone, body.text);
      return Response.json({
        success: true,
        message: 'WhatsApp message sent via linked device.',
        data: {
          ...result,
          snapshot: getWhatsappDirectSnapshot(userId),
        },
      });
    }

    if (body.action === 'test_sync') {
      const sender = body.senderName || 'WhatsApp Live Sync';
      const text =
        body.text ||
        'Urgent verification: Your direct WhatsApp real-time alert pipeline is active and streaming.';
      const ingested = await ingestWhatsappMessageIntoAegis(
        userId,
        {
          externalId: `wa_test_${Date.now()}`,
          senderJid: 'test@s.whatsapp.net',
          senderName: sender,
          senderPhone: 'WhatsApp',
          text,
          timestampIso: new Date().toISOString(),
          isGroup: false,
          priority: classifyRealtimeMessagePriority(text),
        },
        { isSimulated: true }
      );
      return Response.json({
        success: true,
        message: 'Live WhatsApp alert streamed into your Aegis feed.',
        data: {
          ingested,
          snapshot: getWhatsappDirectSnapshot(userId),
        },
      });
    }

    return Response.json({ success: false, message: 'Unsupported action.' }, { status: 400 });
  } catch (err: any) {
    return Response.json(
      {
        success: false,
        message: err?.message || 'WhatsApp direct operation failed.',
      },
      { status: 400 }
    );
  }
}
