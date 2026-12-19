import { Finding, NormalizedUrl } from '../../types';
import { buildReputationLookupUrl } from '../url-normalizer';
import { ReputationCheck, ReputationProvider } from './provider-interface';

interface CacheEntry {
  result: ReputationCheck;
  timestamp: number;
}

export class SafeBrowsingProvider implements ReputationProvider {
  readonly id = 'google_safe_browsing';
  readonly name = 'Google Safe Browsing v4';
  readonly isLocal = false;

  private apiKey: string;
  private timeoutMs: number;
  private cache: Map<string, CacheEntry> = new Map();
  private cacheTtlMs: number = 30 * 60 * 1000; // 30 minutes

  constructor(apiKey: string, timeoutMs: number = 2500) {
    this.apiKey = apiKey.trim();
    this.timeoutMs = timeoutMs;
  }

  /**
   * Performs the lookup and reports whether it was actually completed. A failed lookup
   * is `unavailable`, never `clean`.
   */
  async check(norm: NormalizedUrl): Promise<ReputationCheck> {
    if (!this.apiKey) {
      return { findings: [], state: 'not_checked', detail: 'No API key configured.' };
    }

    const lookupUrl = buildReputationLookupUrl(norm);
    if (!lookupUrl) {
      return { findings: [], state: 'not_checked', detail: 'Unsupported destination.' };
    }

    const cached = this.cache.get(lookupUrl);
    if (cached && Date.now() - cached.timestamp < this.cacheTtlMs) {
      return cached.result;
    }

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(this.apiKey)}`;

      const body = {
        client: {
          clientId: 'phishguard-extension',
          clientVersion: '1.0.0',
        },
        threatInfo: {
          threatTypes: [
            'MALWARE',
            'SOCIAL_ENGINEERING',
            'UNWANTED_SOFTWARE',
            'POTENTIALLY_HARMFUL_APPLICATION',
          ],
          platformTypes: ['ANY_PLATFORM'],
          threatEntryTypes: ['URL'],
          // Destination only: query strings and fragments never reach the provider.
          threatEntries: [{ url: lookupUrl }],
        },
      };

      const response = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(body),
        signal: controller.signal,
      });


      if (!response.ok) {
        // Do not cache or report a failure as a clean result.
        return {
          findings: [],
          state: 'unavailable',
          detail: `Safe Browsing returned HTTP ${response.status}.`,
        };
      }

      const data = await response.json();
      const findings: Finding[] = [];
      const checkedAt = Date.now();

      if (data && Array.isArray(data.matches) && data.matches.length > 0) {
        for (const match of data.matches) {
          const threatType = match.threatType || 'MALICIOUS_RESOURCE';
          findings.push({
            id: 'EXTERNAL_SAFE_BROWSING_MATCH',
            severity: 'critical',
            title: `Safe Browsing Match: ${threatType}`,
            explanation: `Google Safe Browsing intelligence classifies this destination as ${threatType}.`,
            evidence: `Threat type: ${threatType}, Platform: ${match.platformType || 'ANY'}, checked ${new Date(checkedAt).toISOString()}`,
            scoreContribution: 90,
            source: 'external_reputation',
          });
        }
      }

      const result: ReputationCheck = {
        findings,
        state: findings.length > 0 ? 'match' : 'clean',
        checkedAt,
        detail: 'Google Safe Browsing v4',
      };

      // Cache the completed outcome (including a clean answer) for a bounded period.
      this.remember(lookupUrl, { result, timestamp: checkedAt });

      return result;
    } catch {
      // Timeouts, offline mode, and malformed responses are all "unknown", not safe.
      return {
        findings: [],
        state: 'unavailable',
        detail: 'Safe Browsing lookup failed or timed out.',
      };
    } finally {
      clearTimeout(timeoutId);
    }
  }

  async checkUrl(norm: NormalizedUrl): Promise<Finding[]> {
    return (await this.check(norm)).findings;
  }

  private remember(key: string, entry: CacheEntry): void {
    this.cache.delete(key);
    if (this.cache.size >= 256) {
      const oldest = this.cache.keys().next();
      if (!oldest.done) this.cache.delete(oldest.value);
    }
    this.cache.set(key, entry);
  }

  clearCache(): void {
    this.cache.clear();
  }
}
