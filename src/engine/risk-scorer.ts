import {
  DetectionSource,
  EvidenceStrength,
  Finding,
  NormalizedUrl,
  RiskClassification,
  ScanResult,
  ScoreBreakdown,
  StrictnessPolicy,
} from '../types';
import { annotateFindings } from './rule-metadata';

export interface ScoreCalculation {
  score: number;
  classification: RiskClassification;
  evidenceStrength: EvidenceStrength;
  recommendedAction: string;
  sources: DetectionSource[];
  /** Findings that actually contributed to the score (weaker duplicates removed). */
  scoredFindings: Finding[];
  breakdown: ScoreBreakdown;
}

const EMPTY_BREAKDOWN: ScoreBreakdown = {
  findingsTotal: 0,
  policyMultiplier: 1,
  policyAdjusted: 0,
  severityFloor: 0,
  cappedAt100: false,
};

/**
 * Computes deterministic risk score, classification, evidence strength, and recommendations.
 */
export function calculateRiskScore(
  norm: NormalizedUrl,
  findings: Finding[],
  isAllowlisted: boolean,
  policy: StrictnessPolicy = 'balanced'
): ScoreCalculation {
  // 1. If unsupported scheme or unparseable URL
  if (!norm.isSupported) {
    return {
      score: 0,
      classification: 'Unknown',
      evidenceStrength: 'Low',
      recommendedAction: norm.unsupportedReason || 'This page type is unsupported for web URL protection.',
      sources: [],
      scoredFindings: [],
      breakdown: { ...EMPTY_BREAKDOWN },
    };
  }

  // 2. If user allowlisted this domain, bypass risk
  if (isAllowlisted) {
    return {
      score: 0,
      classification: 'Safe',
      evidenceStrength: 'High',
      recommendedAction: 'Domain is in your trusted allowlist. Protection rules bypassed.',
      sources: ['user_allowlist'],
      scoredFindings: [],
      breakdown: { ...EMPTY_BREAKDOWN },
    };
  }

  // 3. Aggregate unique sources
  const sourceSet = new Set<DetectionSource>();
  findings.forEach((f) => sourceSet.add(f.source));
  const sources = Array.from(sourceSet);

  if (findings.length === 0) {
    return {
      score: 0,
      classification: 'Safe',
      evidenceStrength: 'Low', // Honest: no signals observed, but not proof of zero risk
      recommendedAction: 'No phishing indicators observed by local heuristics. Standard web browsing precautions still apply.',
      sources: ['local_heuristic'],
      scoredFindings: [],
      breakdown: { ...EMPTY_BREAKDOWN },
    };
  }

  // 4. Bounded scoring with deduplication
  // Deduplicate redundant rules (e.g., DEEP_SUBDOMAINS vs EXCESSIVE_SUBDOMAINS)
  const processedFindings: Finding[] = [];
  const hasExcessive = findings.some((f) => f.id === 'EXCESSIVE_SUBDOMAINS');

  for (const f of findings) {
    if (f.id === 'DEEP_SUBDOMAINS' && hasExcessive) {
      continue; // Skip weaker subdomain signal if stronger already present
    }
    processedFindings.push(f);
  }

  // Calculate raw total and track maximum single contribution
  let rawScore = 0;
  let maxContribution = 0;
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;

  for (const f of processedFindings) {
    rawScore += f.scoreContribution;
    if (f.scoreContribution > maxContribution) {
      maxContribution = f.scoreContribution;
    }
    if (f.severity === 'critical') criticalCount++;
    if (f.severity === 'high') highCount++;
    if (f.severity === 'medium') mediumCount++;
  }

  // Apply policy adjustment
  let policyMultiplier = 1.0;
  if (policy === 'strict') policyMultiplier = 1.25;
  if (policy === 'permissive') policyMultiplier = 0.8;

  const policyAdjusted = Math.round(rawScore * policyMultiplier);

  // Guarantee minimum score floors for severe findings
  let severityFloor = 0;
  if (criticalCount > 0) {
    severityFloor = 80;
  } else if (highCount > 0) {
    severityFloor = 55;
  } else if (mediumCount >= 2) {
    severityFloor = 45;
  }

  const unclampedScore = Math.max(policyAdjusted, severityFloor);
  const cappedAt100 = unclampedScore > 100;

  // Clamp score strictly between 0 and 100
  const score = Math.max(0, Math.min(100, unclampedScore));

  // Determine classification based on score thresholds
  let classification: RiskClassification = 'Safe';
  if (score >= 50) {
    classification = 'Malicious';
  } else if (score >= 25) {
    classification = 'Suspicious';
  } else {
    classification = 'Safe';
  }

  // Determine Evidence Strength independently of the score
  let evidenceStrength: EvidenceStrength = 'Low';
  if (
    criticalCount > 0 ||
    highCount >= 2 ||
    (highCount >= 1 && mediumCount >= 1) ||
    (highCount >= 1 && score >= 50) ||
    sources.includes('external_reputation') ||
    sources.includes('local_threat_list')
  ) {
    evidenceStrength = 'High';
  } else if (highCount === 1 || mediumCount >= 2 || processedFindings.length >= 2) {
    evidenceStrength = 'Medium';
  } else {
    evidenceStrength = 'Low';
  }

  // Generate actionable recommendation
  let recommendedAction = 'Standard web browsing precautions apply.';
  if (classification === 'Malicious') {
    recommendedAction = 'Do not proceed or submit passwords, payment info, or personal credentials on this website.';
  } else if (classification === 'Suspicious') {
    recommendedAction = 'Proceed with elevated caution. Verify the address bar and domain spelling carefully before logging in.';
  } else if (findings.length > 0) {
    recommendedAction = 'Low observed risk, but minor unusual characteristics were detected. Keep standard awareness.';
  }

  return {
    score,
    classification,
    evidenceStrength,
    recommendedAction,
    sources,
    scoredFindings: processedFindings,
    breakdown: {
      findingsTotal: rawScore,
      policyMultiplier,
      policyAdjusted,
      severityFloor,
      cappedAt100,
    },
  };
}

/**
 * Builds a complete ScanResult from normalization, findings, and scoring.
 */
export function buildScanResult(
  norm: NormalizedUrl,
  findings: Finding[],
  isAllowlisted: boolean,
  durationMs: number,
  policy: StrictnessPolicy = 'balanced'
): ScanResult {
  const calculation = calculateRiskScore(norm, findings, isAllowlisted, policy);

  return {
    id: `scan_${Date.now()}_${Math.random().toString(36).substring(2, 8)}`,
    timestamp: Date.now(),
    url: norm.sanitizedUrl || norm.originalUrl,
    hostname: norm.hostname || 'Unknown Host',
    score: calculation.score,
    scoreBreakdown: calculation.breakdown,
    classification: calculation.classification,
    evidenceStrength: calculation.evidenceStrength,
    // Only findings that contributed are surfaced, so the listed contributions
    // always add up to the explained total. Each carries its own category,
    // confidence, and documented limitations for explainability.
    findings: annotateFindings(calculation.scoredFindings),
    recommendedAction: calculation.recommendedAction,
    sources: calculation.sources,
    isAllowlisted,
    scanDurationMs: durationMs,
  };
}
