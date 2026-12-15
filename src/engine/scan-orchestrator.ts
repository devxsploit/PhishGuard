import { DomSignals, Finding, NormalizedUrl, ReputationReport, ScanResult, UserSettings } from '../types';
import { evaluateHeuristics } from './heuristic-engine';
import { isKnownSafeDomain } from './known-safe-domains';
import { classifyWithOnDeviceMl } from './ml-classifier';
import { LocalThreatProvider } from './reputation/local-provider';
import { RdapDomainAgeProvider } from './reputation/rdap-provider';
import { SafeBrowsingProvider } from './reputation/safe-browsing-provider';
import { ReputationCheck } from './reputation/provider-interface';
import { buildScanResult } from './risk-scorer';
import { normalizeUrl } from './url-normalizer';

export class ScanOrchestrator {
  private localProvider: LocalThreatProvider;
  private safeBrowsingProvider: SafeBrowsingProvider | null = null;
  private rdapProvider: RdapDomainAgeProvider;
  private currentApiKey: string = '';

  constructor(
    localProvider: LocalThreatProvider = new LocalThreatProvider(),
    rdapProvider: RdapDomainAgeProvider = new RdapDomainAgeProvider()
  ) {
    this.localProvider = localProvider;
    this.rdapProvider = rdapProvider;
  }

  /**
   * Updates or instantiates the external reputation provider when settings change.
   */
  private syncReputationProvider(settings: UserSettings): void {
    if (settings.externalReputationEnabled && settings.googleSafeBrowsingApiKey) {
      if (this.currentApiKey !== settings.googleSafeBrowsingApiKey || !this.safeBrowsingProvider) {
        this.currentApiKey = settings.googleSafeBrowsingApiKey;
        this.safeBrowsingProvider = new SafeBrowsingProvider(this.currentApiKey);
      }
    } else {
      this.safeBrowsingProvider = null;
      this.currentApiKey = '';
    }
  }

  /**
   * Checks if the normalized URL matches any entry in the user's allowlist.
   * Matches either exact hostname or registrable domain.
   */
  public isDomainAllowlisted(norm: NormalizedUrl, settings: UserSettings): boolean {
    if (!norm.isSupported || !settings.allowlist || settings.allowlist.length === 0) {
      return false;
    }

    const host = norm.hostname.toLowerCase();
    const regDomain = norm.registrableDomain.toLowerCase();

    for (const entry of settings.allowlist) {
      const allowed = entry.domain.toLowerCase().trim();
      if (host === allowed || regDomain === allowed) {
        return true;
      }
    }

    return false;
  }

  /**
   * Scans a target URL and produces a comprehensive ScanResult, integrating DOM signals,
   * local threat feeds, optional cloud reputation / RDAP checks, and on-device ML scoring.
   */
  public async scan(url: string, settings: UserSettings, domSignals?: DomSignals): Promise<ScanResult> {
    const startTime = performance.now();

    // 1. Normalize
    const norm = normalizeUrl(url);

    // 2. Allowlist Check
    const isAllowlisted = this.isDomainAllowlisted(norm, settings);

    if (isAllowlisted) {
      const durationMs = Math.round(performance.now() - startTime);
      const res = buildScanResult(norm, [], true, durationMs, settings.strictnessPolicy);
      res.domSignals = domSignals;
      res.reputation = { state: 'not_checked', sources: [], detail: 'Domain is allowlisted.' };
      return res;
    }

    // 3. Heuristic Engine (combining URL and DOM signals)
    const findings: Finding[] = evaluateHeuristics(norm, domSignals);

    // 4. Local Threat List Provider (Bloom filter + exact verification)
    const localCheck = await this.localProvider.check(norm);
    findings.push(...localCheck.findings);

    // 5. Optional External Reputation Provider (Google Safe Browsing v4)
    this.syncReputationProvider(settings);
    let externalCheck: ReputationCheck | null = null;
    if (this.safeBrowsingProvider && settings.externalReputationEnabled) {
      try {
        externalCheck = await this.safeBrowsingProvider.check(norm);
        findings.push(...externalCheck.findings);
      } catch {
        // External provider failures are isolated and never disrupt local evaluation
        externalCheck = { findings: [], state: 'unavailable' as const, detail: 'Reputation provider error.' };
      }
    }

    // 6. Optional Opt-In RDAP Domain Age Check (sends only registrable domain)
    if (settings.rdapLookupEnabled) {
      try {
        const rdapCheck = await this.rdapProvider.check(norm);
        findings.push(...rdapCheck.findings);
      } catch {
        // RDAP failures are non-fatal
      }
    }

    // 7. On-Device ML Phishing Classifier (100% local, zero network)
    const mlAssessment = classifyWithOnDeviceMl(norm, domSignals, findings);
    const strongSignalCount = findings.filter((f) => f.scoreContribution >= 20).length;
    if (
      mlAssessment.probability >= 0.88 &&
      strongSignalCount >= 2 &&
      !isKnownSafeDomain(norm.registrableDomain)
    ) {
      findings.push({
        id: 'ML_PHISHING_PROBABILITY',
        severity: 'low',
        title: `On-Device ML High Risk (${Math.round(mlAssessment.probability * 100)}%)`,
        explanation:
          'The local logistic-regression classifier detected a strong combination of phishing URL and page features corroborating the other findings.',
        evidence:
          mlAssessment.topFeatures.length > 0
            ? `Top contributors: ${mlAssessment.topFeatures.map((f) => f.name).join(', ')}`
            : `ML probability ${mlAssessment.probability}`,
        scoreContribution: 10,
        source: 'local_heuristic',
      });
    }

    // 8. Risk Scoring and Classification
    const durationMs = Math.round(performance.now() - startTime);
    const result = buildScanResult(norm, findings, false, durationMs, settings.strictnessPolicy);
    result.domSignals = domSignals;
    result.mlAssessment = mlAssessment;
    result.reputation = this.composeReputation(localCheck, externalCheck, settings);
    return result;
  }

  /**
   * Combines provider outcomes so a failed or disabled check is never reported as a
   * clean result. A single successful local-feed check is labelled as local-only.
   */
  private composeReputation(
    localCheck: { state: ReputationReport['state']; checkedAt?: number; detail?: string },
    externalCheck: { state: ReputationReport['state']; checkedAt?: number; detail?: string } | null,
    settings: UserSettings
  ): ReputationReport {
    const sources: string[] = [];
    if (localCheck.state !== 'not_checked') sources.push(this.localProvider.id);

    if (!externalCheck) {
      return {
        state: localCheck.state === 'not_checked' ? 'not_checked' : localCheck.state,
        sources,
        checkedAt: localCheck.checkedAt,
        detail: settings.externalReputationEnabled
          ? 'Local feed only; external reputation is not configured.'
          : 'Local feed only; external reputation is disabled.',
      };
    }

    if (externalCheck.state !== 'not_checked') sources.push('google_safe_browsing');

    if (localCheck.state === 'match' || externalCheck.state === 'match') {
      return {
        state: 'match',
        sources,
        checkedAt: Math.max(localCheck.checkedAt || 0, externalCheck.checkedAt || 0) || undefined,
        detail: 'A reputation provider returned a match.',
      };
    }

    if (externalCheck.state === 'unavailable') {
      return {
        state: 'unavailable',
        sources,
        checkedAt: localCheck.checkedAt,
        detail: externalCheck.detail || 'External reputation lookup failed.',
      };
    }

    if (externalCheck.state === 'clean') {
      return {
        state: 'clean',
        sources,
        checkedAt: Math.max(localCheck.checkedAt || 0, externalCheck.checkedAt || 0) || undefined,
        detail: 'Local feed and external provider returned no match.',
      };
    }

    return {
      state: localCheck.state,
      sources,
      checkedAt: localCheck.checkedAt,
      detail: 'Local feed only; external reputation is not configured.',
    };
  }
}
