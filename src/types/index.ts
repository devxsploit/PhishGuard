/**
 * PhishGuard Core TypeScript Definitions
 * Strict types for URL normalization, heuristics, reputation, risk scoring, and storage.
 */

export type ProtocolScheme = 'http:' | 'https:' | string;

export interface NormalizedUrl {
  originalUrl: string;
  sanitizedUrl: string; // Query params stripped of tokens/keys
  protocol: ProtocolScheme;
  hostname: string;
  port: string;
  pathname: string;
  search: string;
  hash: string;
  isIp: boolean;
  ipVersion: 4 | 6 | null;
  isPunycode: boolean;
  unicodeHostname: string;
  registrableDomain: string; // e.g. 'example.com' or 'example.co.uk'
  subdomain: string; // e.g. 'login.service'
  publicSuffix: string; // e.g. 'com' or 'co.uk'
  hasCredentials: boolean;
  isSupported: boolean;
  unsupportedReason?: string;
}

export type FindingSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export type DetectionSource =
  | 'local_heuristic'
  | 'dom_inspection'
  | 'local_threat_list'
  | 'external_reputation'
  | 'user_allowlist';

export interface DomSignals {
  hasPasswordField: boolean;
  passwordFieldCount: number;
  hasForm: boolean;
  formAction?: string;
  crossOriginFormAction?: string;
  hasCrossOriginForm: boolean;
  detectedUrgentPhrases: string[];
  pageTitle?: string;
  claimedBrand?: string;
  brandMismatch?: {
    claimedBrand: string;
    actualDomain: string;
  };
  hasHiddenIframe: boolean;
  hiddenIframeSrc?: string;
  isInertSimulation?: boolean;
}

/**
 * Threat hypothesis a finding belongs to. Categories let the UI group evidence by what
 * it actually claims, instead of presenting every anomaly as the same kind of threat.
 */
export type FindingCategory =
  | 'domain_structure'
  | 'brand_impersonation'
  | 'credential_theft'
  | 'social_engineering'
  | 'form_destination'
  | 'dom_behaviour'
  | 'reputation'
  | 'context';

/**
 * How strongly the observation itself supports the finding's claim. Distinct from
 * severity, which expresses potential impact: a reserved documentation range is a
 * certain observation with no impact, while a high-abuse TLD is a statistical hint
 * with real impact if the site is phishing.
 */
export type FindingConfidence = 'low' | 'medium' | 'high';

export interface Finding {
  id: string;
  severity: FindingSeverity;
  title: string;
  explanation: string;
  evidence: string;
  scoreContribution: number;
  source: DetectionSource;
  /** Absent on history entries saved by older builds. */
  category?: FindingCategory;
  confidence?: FindingConfidence;
  /** What this rule cannot establish, so a single finding is not over-read. */
  limitations?: string;
}

export type RiskClassification = 'Safe' | 'Suspicious' | 'Malicious' | 'Unknown';

export type EvidenceStrength = 'Low' | 'Medium' | 'High';

/**
 * Outcome of reputation lookups. `clean` means a provider actually answered with no
 * match; it is not a safety guarantee. `not_checked` and `unavailable` must never be
 * presented as a clean result.
 */
export type ReputationState = 'not_checked' | 'unavailable' | 'clean' | 'match';

export interface ReputationReport {
  state: ReputationState;
  /** Provider ids that were actually consulted (e.g. local_threat_list). */
  sources: string[];
  /** Set only when a provider check completed. */
  checkedAt?: number;
  /** Short, non-sensitive description (provider error, coverage note). */
  detail?: string;
}

/**
 * Explains how the displayed score was derived from the individual findings, so the
 * number in the popup can be audited instead of taken on faith.
 */
export interface ScoreBreakdown {
  findingsTotal: number; // Sum of the scored findings' contributions
  policyMultiplier: number; // Strictness policy adjustment (1.0 balanced)
  policyAdjusted: number; // findingsTotal after the multiplier, before floors
  severityFloor: number; // Minimum enforced by severity (0 when no floor applies)
  cappedAt100: boolean; // Raw score exceeded the maximum and was clamped
}

export interface MlAssessment {
  probability: number; // 0.0 to 1.0 calibrated risk score
  riskTier: 'low' | 'elevated' | 'high';
  topFeatures: Array<{ name: string; contribution: number }>;
}

export interface ScanResult {
  id: string;
  timestamp: number;
  url: string; // Redacted/sanitized representation
  hostname: string;
  score: number; // 0 to 100
  scoreBreakdown?: ScoreBreakdown; // Absent on history entries stored by older builds
  classification: RiskClassification;
  evidenceStrength: EvidenceStrength;
  findings: Finding[];
  recommendedAction: string;
  sources: DetectionSource[];
  isAllowlisted: boolean;
  scanDurationMs: number;
  domSignals?: DomSignals;
  /** Optional on history entries saved by older builds. */
  reputation?: ReputationReport;
  /** On-device logistic regression assessment for explainable zero-day scoring. */
  mlAssessment?: MlAssessment;
}

export type StrictnessPolicy = 'permissive' | 'balanced' | 'strict';

export interface AllowlistEntry {
  id: string;
  domain: string; // Normalized lowercase hostname or registrable domain
  addedAt: number;
  comment?: string;
}

export interface UserSettings {
  protectionEnabled: boolean;
  strictnessPolicy: StrictnessPolicy;
  externalReputationEnabled: boolean;
  googleSafeBrowsingApiKey?: string;
  /** Opt-in RDAP domain registration age check (sends only registrable domain, disabled by default). */
  rdapLookupEnabled?: boolean;
  /** Show a dismissible inline caution banner on unblocked Suspicious credential pages. */
  inlineCautionBannerEnabled?: boolean;
  maxHistoryEntries: number;
  allowlist: AllowlistEntry[];
}

export interface ReputationCacheEntry {
  timestamp: number;
  classification: RiskClassification;
  threatType?: string;
  source: string;
}

export interface StorageSchema {
  version: number;
  settings: UserSettings;
  history: ScanResult[];
  reputationCache: Record<string, ReputationCacheEntry>;
}

// Runtime messaging contracts
export type ExtensionMessage =
  | { type: 'SCAN_URL'; payload: { url: string; forceFresh?: boolean; domSignals?: DomSignals } }
  | { type: 'GET_CURRENT_TAB_STATUS'; payload?: { tabId?: number } }
  | { type: 'INSPECT_PAGE_DOM' }
  | { type: 'PROTECTION_CHANGED'; payload: boolean }
  | { type: 'PAGE_DOM_INSPECTED'; payload: { url: string; domSignals: DomSignals } }
  | { type: 'GET_SETTINGS' }
  | { type: 'UPDATE_SETTINGS'; payload: Partial<UserSettings> }
  | { type: 'ADD_ALLOWLIST'; payload: { domain: string; comment?: string } }
  | { type: 'REMOVE_ALLOWLIST'; payload: { domain: string } }
  | { type: 'CLEAR_HISTORY' }
  | { type: 'RECORD_BYPASS'; payload: { url: string } }
  | { type: 'GET_HISTORY' }
  | { type: 'SHOW_CAUTION_BANNER'; payload: { score: number; reason: string; hostname: string } };

export type MessageResponse<T = unknown> =
  | { success: true; data: T; error?: never }
  | { success: false; error: string; data?: never };
