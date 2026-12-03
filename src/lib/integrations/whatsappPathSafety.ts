import path from 'path';

/**
 * Strictly sanitizes a userId for filesystem session folder isolation
 * and verifies path confinement inside baseDir.
 */
export function resolveConfinedWhatsappSessionDir(baseDir: string, userId: string): string {
  const safeId = String(userId || '')
    .trim()
    .replace(/[^a-zA-Z0-9_-]/g, '_')
    .slice(0, 80);

  if (!safeId || safeId === '_' || safeId === '.' || safeId === '..') {
    throw new Error('Invalid user identifier for WhatsApp session storage.');
  }

  const normalizedBase = path.resolve(baseDir);
  const resolved = path.resolve(normalizedBase, safeId);
  if (!resolved.startsWith(normalizedBase + path.sep)) {
    throw new Error('Resolved WhatsApp session path escaped base directory.');
  }
  return resolved;
}
