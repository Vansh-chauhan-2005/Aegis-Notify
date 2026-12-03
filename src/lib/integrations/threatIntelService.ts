/**
 * Optional server-only threat intelligence helpers:
 * - Google Safe Browsing v4 URL lookup (GOOGLE_SAFE_BROWSING_API_KEY)
 * - VirusTotal v3 file hash lookup (VIRUSTOTAL_API_KEY) — NEVER uploads file content!
 *
 * When env vars are missing, both checks skip silently so the app works with zero setup.
 */

import type { ThreatIntelFinding } from './emailThreatAnalyzer.js';

export function getThreatIntelConfigStatus(): {
  safeBrowsingEnabled: boolean;
  virusTotalEnabled: boolean;
} {
  return {
    safeBrowsingEnabled: Boolean((process.env.GOOGLE_SAFE_BROWSING_API_KEY || '').trim()),
    virusTotalEnabled: Boolean((process.env.VIRUSTOTAL_API_KEY || '').trim()),
  };
}

export async function checkUrlsWithSafeBrowsing(urls: string[]): Promise<{
  checked: boolean;
  findings: ThreatIntelFinding[];
}> {
  const apiKey = (process.env.GOOGLE_SAFE_BROWSING_API_KEY || '').trim();
  if (!apiKey || urls.length === 0) {
    return { checked: false, findings: [] };
  }

  // Strictly filter to valid public http/https URLs (limit 25 per check)
  const validUrls = Array.from(
    new Set(
      urls
        .map((u) => String(u || '').trim())
        .filter((u) => {
          try {
            const parsed = new URL(u);
            return parsed.protocol === 'http:' || parsed.protocol === 'https:';
          } catch {
            return false;
          }
        })
    )
  ).slice(0, 25);

  if (validUrls.length === 0) {
    return { checked: false, findings: [] };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 7_000);
  try {
    const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`;
    const res = await fetch(endpoint, {
      method: 'POST',
      signal: controller.signal,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client: { clientId: 'aegisnotify', clientVersion: '1.0.0' },
        threatInfo: {
          threatTypes: [
            'MALWARE',
            'SOCIAL_ENGINEERING',
            'UNWANTED_SOFTWARE',
            'POTENTIALLY_HARMFUL_APPLICATION',
          ],
          platformTypes: ['ANY_PLATFORM'],
          threatEntryTypes: ['URL'],
          threatEntries: validUrls.map((url) => ({ url })),
        },
      }),
    });

    if (!res.ok) {
      return { checked: false, findings: [] };
    }

    const data = (await res.json().catch(() => null)) as any;
    const matches = Array.isArray(data?.matches) ? data.matches : [];
    const findings: ThreatIntelFinding[] = matches.map((m: any) => ({
      source: 'google_safe_browsing',
      indicator: String(m?.threat?.url || 'URL'),
      verdict: String(m?.threatType || 'UNSAFE_URL'),
      detail: `Flagged by Google Safe Browsing as ${String(m?.threatType || 'unsafe')}.`,
    }));

    return { checked: true, findings };
  } catch {
    return { checked: false, findings: [] };
  } finally {
    clearTimeout(timer);
  }
}

const SHA256_HEX_RE = /^[a-f0-9]{64}$/i;

/**
 * Looks up SHA-256 attachment hashes on VirusTotal WITHOUT uploading any file content.
 */
export async function checkHashesWithVirusTotal(
  items: Array<{ filename: string; sha256: string }>
): Promise<{
  checked: boolean;
  findings: ThreatIntelFinding[];
}> {
  const apiKey = (process.env.VIRUSTOTAL_API_KEY || '').trim();
  const validItems = items.filter((i) => SHA256_HEX_RE.test(i.sha256)).slice(0, 4);
  if (!apiKey || validItems.length === 0) {
    return { checked: false, findings: [] };
  }

  const findings: ThreatIntelFinding[] = [];
  let checkedAny = false;

  for (const item of validItems) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 7_000);
    try {
      const res = await fetch(
        `https://www.virustotal.com/api/v3/files/${encodeURIComponent(item.sha256)}`,
        {
          method: 'GET',
          signal: controller.signal,
          headers: { 'x-apikey': apiKey },
        }
      );
      if (res.status === 404) {
        // Hash unknown to VirusTotal (never upload file!)
        checkedAny = true;
        continue;
      }
      if (!res.ok) continue;

      checkedAny = true;
      const json = (await res.json().catch(() => null)) as any;
      const stats = json?.data?.attributes?.last_analysis_stats;
      const malicious = Number(stats?.malicious || 0);
      const suspicious = Number(stats?.suspicious || 0);
      if (malicious > 0 || suspicious > 0) {
        findings.push({
          source: 'virustotal',
          indicator: item.filename,
          verdict: malicious > 0 ? `${malicious} engines flagged malicious` : `${suspicious} engines flagged suspicious`,
          detail: `VirusTotal hash lookup matched ${malicious} malicious and ${suspicious} suspicious detections (no file was uploaded).`,
        });
      }
    } catch {
      // Non-fatal
    } finally {
      clearTimeout(timer);
    }
  }

  return { checked: checkedAny, findings };
}
