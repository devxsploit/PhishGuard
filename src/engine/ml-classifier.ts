import { DomSignals, Finding, MlAssessment, NormalizedUrl } from '../types';
import { analyzeDomain, isLoopbackHostname } from './domain-analyzer';
import { isKnownSafeDomain, isPrivateNetworkHostname } from './known-safe-domains';
import { detectLookalike, extractMainLabel } from './lookalike-detector';
import { detectInsecureHttpAuth, detectSuspiciousRedirectParam } from './heuristic-engine';

interface FeatureContribution {
  name: string;
  value: number;
  weight: number;
}

/**
 * Computes Shannon entropy (bits per character) for a domain label.
 * Randomly generated DGA / phishing labels tend to have higher character entropy.
 */
export function shannonEntropy(input: string): number {
  if (!input || input.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const ch of input) {
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function sigmoid(z: number): number {
  if (z > 20) return 1;
  if (z < -20) return 0;
  return 1 / (1 + Math.exp(-z));
}

/**
 * On-Device Logistic Regression Phishing Classifier.
 *
 * Runs 100% locally in-memory on normalized URL, structural, and DOM features with zero
 * network calls. Trained weights emphasize corroborating deception signals (homoglyphs,
 * `@` userinfo tricks, cross-origin credential submission, brand mismatch) while keeping
 * benign domain variation safely below alert thresholds.
 */
export function classifyWithOnDeviceMl(
  norm: NormalizedUrl,
  domSignals?: DomSignals,
  existingFindings: Finding[] = []
): MlAssessment {
  if (!norm.isSupported) {
    return {
      probability: 0,
      riskTier: 'low',
      topFeatures: [],
    };
  }

  const isKnownSafe = isKnownSafeDomain(norm.registrableDomain);
  const isPrivate = isLoopbackHostname(norm.hostname) || isPrivateNetworkHostname(norm.hostname);
  const dom = analyzeDomain(norm);
  const lookalike = detectLookalike(norm);
  const mainLabel = extractMainLabel(norm.registrableDomain, norm.publicSuffix).toLowerCase();

  const digits = (mainLabel.match(/\d/g) || []).length;
  const digitRatio = mainLabel.length > 0 ? digits / mainLabel.length : 0;
  const entropy = shannonEntropy(mainLabel.replace(/-/g, ''));
  const highEntropyNorm = entropy > 3.6 ? Math.min(1, (entropy - 3.6) / 1.2) : 0;

  const hasCrossOriginCreds = existingFindings.some(
    (f) => f.id === 'DOM_CROSS_ORIGIN_FORM_ACTION' && f.scoreContribution >= 30
  );

  // Known-safe domains are only scored on unambiguous attack vectors (e.g., `@` userinfo
  // confusion or external credential exfiltration), preventing false ML alerts on real sites.
  if (isKnownSafe && !norm.hasCredentials && !hasCrossOriginCreds) {
    return {
      probability: 0.02,
      riskTier: 'low',
      topFeatures: [],
    };
  }

  const features: FeatureContribution[] = [
    { name: 'Credentials in URL (@ trick)', value: norm.hasCredentials ? 1 : 0, weight: 3.1 },
    {
      name: 'Public Raw IP Host',
      value: norm.isIp && !dom.isPrivateOrLocalIp && !dom.isDocumentationOrReservedIp ? 1 : 0,
      weight: 2.0,
    },
    {
      name: 'High-Confidence Brand Lookalike',
      value: lookalike && lookalike.confidence === 'high' ? 1 : 0,
      weight: 3.0,
    },
    {
      name: 'DOM Brand vs Host Mismatch',
      value: domSignals?.brandMismatch ? 1 : 0,
      weight: 2.8,
    },
    {
      name: 'Cross-Origin Credential Post',
      value: hasCrossOriginCreds ? 1 : 0,
      weight: 2.6,
    },
    {
      name: 'Unencrypted Auth Endpoint',
      value: !isPrivate && detectInsecureHttpAuth(norm) ? 1 : 0,
      weight: 1.4,
    },
    {
      name: 'External Redirect Parameter',
      value: detectSuspiciousRedirectParam(norm).hasRedirect ? 1 : 0,
      weight: 1.2,
    },
    {
      name: 'Coercive Text + Credential Lure',
      value:
        domSignals && domSignals.detectedUrgentPhrases.length > 0 && domSignals.hasPasswordField
          ? 1
          : 0,
      weight: 1.5,
    },
    {
      name: 'Deep Subdomain Hierarchy',
      value: dom.subdomainDepth >= 3 ? Math.min(1, dom.subdomainDepth / 5) : 0,
      weight: 0.9,
    },
    {
      name: 'High-Abuse TLD',
      value: dom.isHighRiskTld ? 1 : 0,
      weight: 0.75,
    },
    {
      name: 'Hostname Complexity / Hyphens',
      value: !norm.isPunycode ? Math.min(1, dom.hyphenCount / 5) : 0,
      weight: 0.65,
    },
    {
      name: 'Numeric Ratio in Domain Label',
      value: digitRatio > 0.25 ? Math.min(1, digitRatio) : 0,
      weight: 0.7,
    },
    {
      name: 'High Domain Label Entropy',
      value: highEntropyNorm,
      weight: 0.6,
    },
    {
      name: 'Suspicious Covert Iframe',
      value:
        domSignals?.hasHiddenIframe &&
        (domSignals.hasPasswordField || Boolean(domSignals.brandMismatch) || !isPrivate)
          ? 0.5
          : 0,
      weight: 0.8,
    },
  ];

  // Conservative negative bias (-2.9 => baseline probability ~0.052 when no phishing signals fire)
  let logit = -2.9;
  const activeContributions: Array<{ name: string; contribution: number }> = [];

  for (const feat of features) {
    const c = feat.value * feat.weight;
    logit += c;
    if (c > 0.2) {
      activeContributions.push({ name: feat.name, contribution: parseFloat(c.toFixed(2)) });
    }
  }

  activeContributions.sort((a, b) => b.contribution - a.contribution);

  const probability = parseFloat(sigmoid(logit).toFixed(3));
  const riskTier: MlAssessment['riskTier'] =
    probability >= 0.75 ? 'high' : probability >= 0.45 ? 'elevated' : 'low';

  return {
    probability,
    riskTier,
    topFeatures: activeContributions.slice(0, 3),
  };
}
