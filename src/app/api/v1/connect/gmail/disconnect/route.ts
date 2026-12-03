import { authenticateUserRequest } from '../../../../../../lib/auth/requestAuth.js';
import { revokeAndDeleteStoredGmailToken } from '../../../../../../lib/integrations/gmailOAuthService.js';

export async function POST(request: Request) {
  const auth = authenticateUserRequest(request);
  if (!auth.ok || !auth.user) {
    return auth.response!;
  }

  const result = await revokeAndDeleteStoredGmailToken(auth.user.userId);
  return Response.json({
    success: true,
    message: result.revokedAtGoogle
      ? 'Gmail disconnected, token revoked at Google, and encrypted credentials deleted.'
      : 'Gmail disconnected and stored encrypted credentials deleted.',
    data: result,
  });
}
