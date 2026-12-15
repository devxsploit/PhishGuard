import { Finding, ReputationReport, ScanResult, ScoreBreakdown } from '../types';

const MAX_FINDINGS = 50;
const MAX_TITLE = 200;
const MAX_EXPLANATION = 1200;
const MAX_EVIDENCE = 600;
const MAX_LIMITATION = 500;

const SEVERITIES = new Set(['info', 'low', 'medium', 'high', 'critical']);
const CATEGORIES = new Set([
  'domain_structure',
  'brand_impersonation',
  'credential_theft',
  'social_engineering',
  'form_destination',
  'dom_behaviour',
  'reputation',
  'context',
]);
const CONFIDENCES = new Set(['low', 'medium', 'high']);
const REPUTATION_STATES = new Set(['not_checked', 'unavailable', 'clean', 'match']);

export interface SerializedWarningFinding {
  id: string;
  severity: Finding['severity'];
  title: string;
  explanation: string;
  evidence: string;
  scoreContribution: number;
  source: string;
  category?: Finding['category'];
  confidence?: Finding['confidence'];
  limitations?: string;
}

/**
 * Reduces scan findings to the bounded, display-safe fields the interstitial renders.
 * This is the only supported serialization path: it keeps explainability metadata that
 * the warning page needs instead of dropping it at the messaging boundary.
 */
export function serializeWarningFindings(findings: Finding[]): SerializedWarningFinding[] {
  return findings.slice(0, MAX_FINDINGS).map((finding) => {
    const serialized: SerializedWarningFinding = {
      id: String(finding.id).slice(0, 80),
      severity: SEVERITIES.has(finding.severity) ? finding.severity : 'medium',
      title: String(finding.title || 'Detected Indicator').slice(0, MAX_TITLE),
      explanation: String(finding.explanation || '').slice(0, MAX_EXPLANATION),
      evidence: String(finding.evidence || '').slice(0, MAX_EVIDENCE),
      scoreContribution: Number.isFinite(finding.scoreContribution)
        ? Math.max(0, Math.min(100, Math.round(finding.scoreContribution)))
        : 0,
      source: String(finding.source || 'local_heuristic').slice(0, 40),
    };

    if (finding.category && CATEGORIES.has(finding.category)) {
      serialized.category = finding.category;
    }
    if (finding.confidence && CONFIDENCES.has(finding.confidence)) {
      serialized.confidence = finding.confidence;
    }
    if (finding.limitations) {
      serialized.limitations = String(finding.limitations).slice(0, MAX_LIMITATION);
    }

    return serialized;
  });
}

function serializeBreakdown(breakdown?: ScoreBreakdown): ScoreBreakdown | undefined {
  if (!breakdown) return undefined;
  return {
    findingsTotal: Math.max(0, Math.round(breakdown.findingsTotal)),
    policyMultiplier: breakdown.policyMultiplier,
    policyAdjusted: Math.max(0, Math.round(breakdown.policyAdjusted)),
    severityFloor: Math.max(0, Math.round(breakdown.severityFloor)),
    cappedAt100: Boolean(breakdown.cappedAt100),
  };
}

function serializeReputation(reputation?: ReputationReport): ReputationReport | undefined {
  if (!reputation || !REPUTATION_STATES.has(reputation.state)) return undefined;
  return {
    state: reputation.state,
    sources: Array.isArray(reputation.sources)
      ? reputation.sources.filter((s) => typeof s === 'string').slice(0, 5)
      : [],
    checkedAt:
      typeof reputation.checkedAt === 'number' && Number.isFinite(reputation.checkedAt)
        ? reputation.checkedAt
        : undefined,
    detail: reputation.detail ? String(reputation.detail).slice(0, 200) : undefined,
  };
}

/**
 * Builds the warning-page URL from a scan result. Returns null when the target is not a
 * plain web URL or when the payload cannot be safely represented.
 */
export function buildWarningPageUrl(
  warningPageBase: string,
  tabId: number,
  result: ScanResult
): string | null {
  try {
    const target = new URL(result.url);
    if ((target.protocol !== 'http:' && target.protocol !== 'https:') || !target.hostname) {
      return null;
    }
  } catch {
    return null;
  }

  const params = new URLSearchParams({
    url: result.url,
    host: result.hostname,
    score: String(Math.max(0, Math.min(100, Math.round(result.score)))),
    classification: result.classification,
    action: result.recommendedAction,
    tabId: String(tabId),
    findings: JSON.stringify(serializeWarningFindings(result.findings)),
  });

  const breakdown = serializeBreakdown(result.scoreBreakdown);
  if (breakdown) params.set('breakdown', JSON.stringify(breakdown));

  const reputation = serializeReputation(result.reputation);
  if (reputation) params.set('reputation', JSON.stringify(reputation));

  return `${warningPageBase}?${params.toString()}`;
}
