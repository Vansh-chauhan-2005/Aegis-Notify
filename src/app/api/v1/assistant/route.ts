import { z } from 'zod';
import { authenticateUserRequest } from '../../../../lib/auth/requestAuth.js';
import { enforceRateLimit } from '../../../../lib/queue/worker.js';
import {
  runAssistantCompletion,
  runAssistantHealthCheck,
} from '../../../../lib/assistant/assistantService.js';

const AssistantRequestSchema = z.object({
  message: z.string().trim().min(1, 'Please enter a message.').max(6000, 'Message is too long (max 6,000 characters).'),
  reasoningMode: z.enum(['standard', 'deep', 'fast']).optional().default('standard'),
  rolePreset: z
    .enum(['sentinel_analyst', 'incident_responder', 'policy_advisor', 'fast_triage', 'custom'])
    .optional()
    .default('sentinel_analyst'),
  customFocus: z.string().trim().max(400).optional(),
  // Opt-in notification excerpt ONLY when user explicitly confirmed sending it
  optedInMessageContext: z.string().trim().max(2500).optional(),
  explicitUserOptIn: z.boolean().optional().default(false),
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

/**
 * GET /api/v1/assistant — Health check ("Test Assistant" button in Settings).
 * Never exposes API key; returns OK or exact error code + available models on 404.
 */
export async function GET(request: Request) {
  const auth = authenticateUserRequest(request);
  if (!auth.ok || !auth.user) {
    return auth.response!;
  }

  const rate = await enforceRateLimit(`assistant_health:${auth.user.userId}`, 12, 60);
  if (!rate.allowed) {
    return Response.json(
      {
        success: false,
        errorCode: 'RATE_LIMITED',
        message: 'Too many health checks. Please wait a minute.',
      },
      { status: 429 }
    );
  }

  const health = await runAssistantHealthCheck();
  return Response.json(
    {
      success: health.ok,
      ...health,
    },
    { status: health.ok ? 200 : 200 } // Always return clean JSON payload with ok: boolean so Settings displays exact status
  );
}

/**
 * POST /api/v1/assistant — Server-only Gemini Assistant proxy.
 * Never logs prompts/answers to telemetry; enforces rate limits, size limits, timeout, backoff, and privacy checks.
 */
export async function POST(request: Request) {
  const auth = authenticateUserRequest(request);
  if (!auth.ok || !auth.user) {
    return auth.response!;
  }

  const rateResult = await enforceRateLimit(`assistant:${auth.user.userId}`, 25, 60);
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
      { success: false, errorCode: 'INVALID_JSON', message: 'Request body must be valid JSON.' },
      { status: 400 }
    );
  }

  const parsed = AssistantRequestSchema.safeParse(body);
  if (!parsed.success) {
    return Response.json(
      {
        success: false,
        errorCode: 'VALIDATION_ERROR',
        message: parsed.error.issues[0]?.message || 'Invalid assistant request payload.',
      },
      { status: 400 }
    );
  }

  const data = parsed.data;
  const safeContext =
    data.explicitUserOptIn && data.optedInMessageContext ? data.optedInMessageContext : undefined;

  const result = await runAssistantCompletion({
    message: data.message,
    history: data.history,
    rolePreset: data.rolePreset,
    reasoningMode: data.reasoningMode,
    customFocus: data.customFocus,
    optedInMessageContext: safeContext,
  });

  if (!result.ok) {
    return Response.json(
      {
        success: false,
        errorCode: result.errorCode || 'ASSISTANT_ERROR',
        modelUsed: result.modelUsed,
        message: result.friendlyError || 'Unable to reach AI assistant right now.',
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
    reasoningMode: data.reasoningMode,
    message: 'Response generated successfully.',
  });
}
