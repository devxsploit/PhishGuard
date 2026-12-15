import { Finding, NormalizedUrl } from '../../types';
import { BloomFilter } from './bloom-filter';
import { ReputationCheck, ReputationProvider } from './provider-interface';

export interface LocalThreatDataset {
  version: string;
  updatedAt: string;
  blockedDomains: Set<string>;
}

// Versioned local threat list of confirmed phishing / malware domains and test fixtures.
// Synchronized with public/rules/known-threats.json for MV3 declarativeNetRequest blocking.
export const LOCAL_THREAT_DATABASE: LocalThreatDataset = {
  version: '2026.12.1',
  updatedAt: '2026-12-15T00:00:00Z',
  blockedDomains: new Set([
    'phishing-test-site.example',
    'malware-test-site.example',
    'credential-harvest-demo.test',
    'evil-paypal-verify.com',
    'secure-apple-id-login.xyz',
    'account-update-microsoft365.top',
    'bankofamerica-login-security.online',
    'chase-verify-billing.site',
    'netflix-payment-expired.info',
    'paypa1-resolution-center.xyz',
    'amazon-order-refund-verify.top',
    'micros0ft-sso-reauth.com',
    'coinbase-wallet-recovery-alert.xyz',
    'binance-kyc-unlock-portal.top',
    'dhl-express-parcel-fee-claim.click',
    'fedex-customs-clearance-pay.work',
    'irs-tax-refund-claim-portal.loan',
    'metamask-seed-verify-sync.xyz',
    'steam-trade-gift-verify.top',
    'google-drive-shared-doc-auth.xyz',
  ]),
};

export class LocalThreatProvider implements ReputationProvider {
  readonly id = 'local_threat_list';
  readonly name = 'PhishGuard Local Threat Intelligence';
  readonly isLocal = true;

  private dataset: LocalThreatDataset;
  private bloom: BloomFilter;

  constructor(dataset: LocalThreatDataset = LOCAL_THREAT_DATABASE) {
    this.dataset = dataset;
    this.bloom = new BloomFilter(Math.max(2048, dataset.blockedDomains.size * 32), 4);
    this.rebuildBloom();
  }

  private rebuildBloom(): void {
    for (const domain of this.dataset.blockedDomains) {
      this.bloom.add(domain.toLowerCase());
    }
  }

  /**
   * Returns a shallow copy of the domains currently tracked by this local feed.
   */
  getBlockedDomains(): string[] {
    return Array.from(this.dataset.blockedDomains);
  }

  async check(norm: NormalizedUrl): Promise<ReputationCheck> {
    const findings: Finding[] = [];
    if (!norm.isSupported || !norm.registrableDomain) {
      return { findings, state: 'not_checked', detail: 'Unsupported destination.' };
    }

    const domainLower = norm.registrableDomain.toLowerCase();
    const hostLower = norm.hostname.toLowerCase();

    // Fast O(1) Bloom-filter pre-check followed by exact Set verification (zero Bloom false positives)
    const candidateHit = this.bloom.mightContain(domainLower) || this.bloom.mightContain(hostLower);
    const exactMatch =
      candidateHit &&
      (this.dataset.blockedDomains.has(domainLower) || this.dataset.blockedDomains.has(hostLower));

    if (exactMatch) {
      findings.push({
        id: 'LOCAL_THREAT_FEED_MATCH',
        severity: 'critical',
        title: 'Known Malicious Phishing Domain',
        explanation: `This domain matches a confirmed entry in the PhishGuard local threat intelligence feed (Dataset v${this.dataset.version}).`,
        evidence: `Domain '${norm.registrableDomain}' is listed as an active phishing/malware host.`,
        scoreContribution: 85,
        source: 'local_threat_list',
      });
    }

    return {
      findings,
      state: findings.length > 0 ? 'match' : 'clean',
      checkedAt: Date.now(),
      detail: `Local feed v${this.dataset.version} (${this.dataset.blockedDomains.size} verified IOCs)`,
    };
  }

  async checkUrl(norm: NormalizedUrl): Promise<Finding[]> {
    return (await this.check(norm)).findings;
  }
}
