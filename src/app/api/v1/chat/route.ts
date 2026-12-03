import { z } from 'zod';
import { authenticateUserRequest } from '../../../../lib/auth/requestAuth.js';
import { enforceRateLimit } from '../../../../lib/queue/worker.js';
import { runAssistantCompletion } from '../../../../lib/assistant/assistantService.js';

const ChatRequestSchema = z.object({
  message: z.string().trim().min(1, 'Please enter a message.').max(6000, 'Message is too long.'),
  model: z.string().max(80).optional(),
  reasoningMode: z.enum(['standard', 'deep', 'fast']).optional().default('standard'),
  rolePreset: z
    .enum(['sentinel_analyst', 'incident_responder', 'policy_advisor', 'fast_triage', 'custom'])
    .optional()
    .default('sentinel_analyst'),
  alertsSummary: z.string().trim().max(2500).optional(),
  explicitUserOptIn: z.boolean().optional().default(false),
  customFocus: z.string().trim().max(400).optional(),
  history: z
    .array(
      z.object({
        role: z.enum(['user', 'model']),
        text: z.string().min(1).max(12000),
      })
    )
    .max(30)
    .optional()
    .default([]),
});

export async function POST(request: Request) {
  const auth = authenticateUserRequest(request);
  if (!auth.ok || !auth.user) {
    return auth.response!;
  }

  const rateResult = await enforceRateLimit(`chat:${auth.user.userId}`, 25, 60);
  if (!rateResult.allowed) {
    return Response.json(
      {
        success: false,
        errorCode: 'USER_RATE_LIMIT',
        error: 'Too Many Requests',
        message: 'Assistant is busy, try again in a few minutes.',
      },
      { status: 429 }
    );
  }

  const body = await request.json().catch(() => null);
  if (!body || typeof body !== 'object') {
    return Response.json(
      { success: false, error: 'Invalid JSON', message: 'Request body must be valid JSON.' },
      { status: 400 }
    );
  }

  const parsed = ChatRequestSchema.safeParse(body);
  if (!parsed.success) {
    return Response.json(
      {
        success: false,
        error: 'Validation Error',
        message: parsed.error.issues[0]?.message || 'Invalid chat request payload.',
      },
      { status: 400 }
    );
  }

  const { message, reasoningMode, rolePreset, alertsSummary, explicitUserOptIn, customFocus, history } =
    parsed.data;

  const result = await runAssistantCompletion({
    message,
    history,
    rolePreset,
    reasoningMode,
    customFocus,
    optedInMessageContext: explicitUserOptIn && alertsSummary ? alertsSummary : undefined,
  });

  if (!result.ok) {
    return Response.json(
      {
        success: false,
        errorCode: result.errorCode || 'ASSISTANT_ERROR',
        modelUsed: result.modelUsed,
        message: result.friendlyError || 'Unable to process chat request right now.',
        ...(result.availableModels ? { availableModels: result.availableModels } : {}),
        ...(result.offlineFallback ? { offlineFallback: result.offlineFallback } : {}),
      },
      { status: result.httpStatus }
    );
  }

  return Response.json({
    success: true,
    reply: result.reply,
    modelUsed: result.modelUsed,
    reasoningMode,
    message: 'Response generated successfully.',
  });
}
