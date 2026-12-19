import { Finding, NormalizedUrl } from '../../types';
import { isLoopbackHostname, isReservedDocumentationDomain } from '../domain-analyzer';
import { isKnownSafeDomain, isPrivateNetworkHostname } from '../known-safe-domains';
import { ReputationCheck, ReputationProvider } from './provider-interface';

interface RdapCacheEntry {
  result: ReputationCheck;
  timestamp: number;
}

const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * Privacy-preserving Opt-In RDAP Domain Registration Age Provider.
 *
 * Queries public IANA/RDAP bootstrap (`https://rdap.org/domain/<registrableDomain>`).
 * Privacy safeguards:
 *  - Disabled by default; only runs when explicitly enabled by the user.
 *  - Transmits ONLY the registrable domain (never paths, query params, or fragments).
 *  - Skips loopback, private LAN, RFC-reserved test domains, and curated known-safe domains.
 *  - Caches answers in memory for 24 hours to avoid repeated lookups.
 */
export class RdapDomainAgeProvider implements ReputationProvider {
  readonly id = 'rdap_domain_age';
  readonly name = 'RDAP Domain Registration Age';
  readonly isLocal = false;

  private timeoutMs: number;
  private cache = new Map<string, RdapCacheEntry>();
  private cacheTtlMs = DAY_MS;

  constructor(timeoutMs: number = 2500) {
    this.timeoutMs = timeoutMs;
  }

  async check(norm: NormalizedUrl): Promise<ReputationCheck> {
    if (!norm.isSupported || norm.isIp || !norm.registrableDomain) {
      return { findings: [], state: 'not_checked', detail: 'Not applicable to IP or unsupported destination.' };
    }

    const regDomain = norm.registrableDomain.toLowerCase();

    if (
      isLoopbackHostname(norm.hostname) ||
      isPrivateNetworkHostname(norm.hostname) ||
      isReservedDocumentationDomain(norm.hostname) ||
      isKnownSafeDomain(regDomain)
    ) {
      return { findings: [], state: 'not_checked', detail: 'Skipped for local, reserved, or known-safe domain.' };
    }

    const cached = this.cache.get(regDomain);
    if (cached && Date.now() - cached.timestamp < this.cacheTtlMs) {
      return cached.result;
    }

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const endpoint = `https://rdap.org/domain/${encodeURIComponent(regDomain)}`;
      const response = await fetch(endpoint, {
        method: 'GET',
        headers: { Accept: 'application/rdap+json, application/json' },
        signal: controller.signal,
      });

      if (!response.ok) {
        return {
          findings: [],
          state: 'unavailable',
          detail: `RDAP returned HTTP ${response.status}.`,
        };
      }

      const data = await response.json();
      const checkedAt = Date.now();
      const events: Array<{ eventAction?: string; eventDate?: string }> = Array.isArray(data?.events)
        ? data.events
        : [];

      const regEvent = events.find(
        (e) =>
          typeof e?.eventAction === 'string' &&
          e.eventAction.toLowerCase() === 'registration' &&
          typeof e?.eventDate === 'string'
      );

      if (!regEvent?.eventDate) {
        const res: ReputationCheck = {
          findings: [],
          state: 'clean',
          checkedAt,
          detail: 'RDAP registration date unavailable.',
        };
        this.remember(regDomain, { result: res, timestamp: checkedAt });
        return res;
      }

      const registeredMs = Date.parse(regEvent.eventDate);
      if (!Number.isFinite(registeredMs)) {
        return { findings: [], state: 'unavailable', detail: 'Unparseable RDAP registration timestamp.' };
      }

      const ageDays = Math.max(0, Math.floor((checkedAt - registeredMs) / DAY_MS));
      const findings: Finding[] = [];

      if (ageDays < 14) {
        findings.push({
          id: 'RECENTLY_REGISTERED_DOMAIN',
          severity: 'medium',
          title: 'Very Recently Registered Domain',
          explanation:
            'RDAP records indicate this domain was registered within the past 14 days. Throwaway phishing domains are frequently created shortly before campaigns launch.',
          evidence: `Domain '${regDomain}' registered ${ageDays} day(s) ago (${regEvent.eventDate}).`,
          scoreContribution: 25,
          source: 'external_reputation',
        });
      } else if (ageDays < 30) {
        findings.push({
          id: 'NEWLY_REGISTERED_DOMAIN',
          severity: 'low',
          title: 'Newly Registered Domain (< 30 Days)',
          explanation:
            'RDAP records indicate this domain is less than 30 days old. New domains warrant extra caution if they request credentials or payments.',
          evidence: `Domain '${regDomain}' registered ${ageDays} day(s) ago (${regEvent.eventDate}).`,
          scoreContribution: 15,
          source: 'external_reputation',
        });
      }

      const result: ReputationCheck = {
        findings,
        state: 'clean',
        checkedAt,
        detail: `RDAP domain age: ${ageDays} day(s)`,
      };
      this.remember(regDomain, { result, timestamp: checkedAt });
      return result;
    } catch {
      return {
        findings: [],
        state: 'unavailable',
        detail: 'RDAP lookup failed or timed out.',
      };
    } finally {
      clearTimeout(timeoutId);
    }
  }

  async checkUrl(norm: NormalizedUrl): Promise<Finding[]> {
    return (await this.check(norm)).findings;
  }

  private remember(key: string, entry: RdapCacheEntry): void {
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
