import React, { useEffect, useState } from 'react';
import { AlertOctagon, ArrowLeft, ChevronDown, ChevronUp, ShieldCheck, CheckCircle } from 'lucide-react';
import { ExtensionMessage, Finding, ReputationReport, ScoreBreakdown } from '../types';
import { CATEGORY_LABELS } from '../engine/rule-metadata';

const FINDING_SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;
const FINDING_CATEGORIES = [
  'domain_structure',
  'brand_impersonation',
  'credential_theft',
  'social_engineering',
  'form_destination',
  'dom_behaviour',
  'reputation',
  'context',
] as const;
const FINDING_CONFIDENCES = ['low', 'medium', 'high'] as const;

function normalizeFindings(raw: unknown): Finding[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .filter((item): item is Record<string, unknown> => !!item && typeof item === 'object')
    .slice(0, 50)
    .map((item, index) => ({
      id: typeof item.id === 'string' ? item.id : `finding_${index}`,
      severity: (FINDING_SEVERITIES as readonly string[]).includes(String(item.severity))
        ? (item.severity as Finding['severity'])
        : 'medium',
      title: typeof item.title === 'string' ? item.title : 'Detected Indicator',
      explanation: typeof item.explanation === 'string' ? item.explanation : '',
      evidence: typeof item.evidence === 'string' ? item.evidence : '',
      scoreContribution: typeof item.scoreContribution === 'number' ? item.scoreContribution : 0,
      source: (['local_heuristic', 'dom_inspection', 'local_threat_list', 'external_reputation', 'user_allowlist'] as readonly string[]).includes(String(item.source))
        ? (item.source as Finding['source'])
        : 'dom_inspection',
      category: (FINDING_CATEGORIES as readonly string[]).includes(String(item.category))
        ? (item.category as Finding['category'])
        : undefined,
      confidence: (FINDING_CONFIDENCES as readonly string[]).includes(String(item.confidence))
        ? (item.confidence as Finding['confidence'])
        : undefined,
      limitations: typeof item.limitations === 'string' ? item.limitations.slice(0, 500) : undefined,
    }));
}

export const App: React.FC = () => {
  const [targetUrl, setTargetUrl] = useState<string>('');
  const [targetHost, setTargetHost] = useState<string>('');
  const [score, setScore] = useState<number>(85);
  const [classification, setClassification] = useState<string>('Malicious');
  const [actionReason, setActionReason] = useState<string>('');
  const [findings, setFindings] = useState<Finding[]>([]);
  const [showDetails, setShowDetails] = useState<boolean>(false);
  const [showAdvanced, setShowAdvanced] = useState<boolean>(false);
  const [allowlistDone, setAllowlistDone] = useState<boolean>(false);
  const [breakdown, setBreakdown] = useState<ScoreBreakdown | null>(null);
  const [reputation, setReputation] = useState<ReputationReport | null>(null);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const rawUrl = params.get('url') || '';
    const rawHost = params.get('host') || '';
    const rawScore = parseInt(params.get('score') || '', 10);
    const c = params.get('classification') || 'Unknown';
    const a = params.get('action') || 'Deceptive or high-risk phishing indicators were detected.';
    const fStr = params.get('findings');
    const bStr = params.get('breakdown');
    const rStr = params.get('reputation');

    let validatedUrl = '';
    let parsedTarget: URL | null = null;
    try {
      const candidate = new URL(rawUrl);
      if ((candidate.protocol === 'http:' || candidate.protocol === 'https:') && candidate.hostname) {
        parsedTarget = candidate;
        validatedUrl = rawUrl;
      }
    } catch {
      validatedUrl = '';
    }

    const hostLooksValid = /^[a-z0-9.-]{1,253}$/i.test(rawHost);
    const displayHost = hostLooksValid ? rawHost : parsedTarget?.hostname || 'Unknown Host';

    let parsedFindings: Finding[] = [];
    if (fStr) {
      try {
        parsedFindings = normalizeFindings(JSON.parse(fStr));
      } catch {
        // Ignore malformed findings
      }
    }

    if (bStr) {
      try {
        const rawBreakdown = JSON.parse(bStr);
        if (rawBreakdown && typeof rawBreakdown === 'object') {
          setBreakdown({
            findingsTotal: Number(rawBreakdown.findingsTotal) || 0,
            policyMultiplier:
              typeof rawBreakdown.policyMultiplier === 'number' ? rawBreakdown.policyMultiplier : 1,
            policyAdjusted: Number(rawBreakdown.policyAdjusted) || 0,
            severityFloor: Number(rawBreakdown.severityFloor) || 0,
            cappedAt100: Boolean(rawBreakdown.cappedAt100),
          });
        }
      } catch {
        // Ignore malformed breakdown
      }
    }

    if (rStr) {
      try {
        const rawReputation = JSON.parse(rStr);
        const states = ['not_checked', 'unavailable', 'clean', 'match'];
        if (rawReputation && states.includes(rawReputation.state)) {
          setReputation({
            state: rawReputation.state,
            sources: Array.isArray(rawReputation.sources)
              ? rawReputation.sources.filter((s: unknown) => typeof s === 'string').slice(0, 5)
              : [],
            checkedAt:
              typeof rawReputation.checkedAt === 'number' ? rawReputation.checkedAt : undefined,
            detail: typeof rawReputation.detail === 'string' ? rawReputation.detail : undefined,
          });
        }
      } catch {
        // Ignore malformed reputation
      }
    } else if (a.includes('MV3 network ruleset')) {
      setReputation({
        state: 'match',
        sources: ['local_threat_list'],
        detail: 'Blocked by MV3 declarativeNetRequest static ruleset.',
      });
    }

    setTargetUrl(validatedUrl);
    setTargetHost(displayHost);
    setScore(Number.isFinite(rawScore) ? Math.max(0, Math.min(100, rawScore)) : 0);
    setClassification(['Safe', 'Suspicious', 'Malicious', 'Unknown'].includes(c) ? c : 'Unknown');
    setActionReason(a);
    setFindings(parsedFindings);
  }, []);

  const handleReturnToSafety = () => {
    if (window.history.length > 1) {
      window.history.back();
    } else {
      window.location.href = 'about:blank';
    }
  };

  const handleProceedUnsafe = async () => {
    if (!targetUrl) return;
    if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
      const msg: ExtensionMessage = { type: 'RECORD_BYPASS', payload: { url: targetUrl } };
      chrome.runtime.sendMessage(msg, () => {
        window.location.href = targetUrl;
      });
    } else {
      window.location.href = targetUrl;
    }
  };

  const handleAddToAllowlist = async () => {
    if (!targetHost) return;
    if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
      const msg: ExtensionMessage = {
        type: 'ADD_ALLOWLIST',
        payload: { domain: targetHost, comment: 'Added from warning page' },
      };
      chrome.runtime.sendMessage(msg, () => setAllowlistDone(true));
    } else {
      setAllowlistDone(true);
    }
  };

  const confirmedThreat = reputation?.state === 'match';
  const heading = confirmedThreat ? 'Known Malicious Site Blocked' : 'Dangerous Site Blocked';

  return (
    <div
      style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        minHeight: '100vh',
        backgroundColor: 'var(--bg-primary)',
        padding: '24px',
      }}
    >
      <div
        className="card"
        style={{
          maxWidth: '520px',
          width: '100%',
          padding: '28px',
          display: 'flex',
          flexDirection: 'column',
          gap: '20px',
        }}
      >
        {/* Calm authoritative header */}
        <div style={{ display: 'flex', alignItems: 'flex-start', gap: '14px' }}>
          <div
            style={{
              width: '42px',
              height: '42px',
              borderRadius: '11px',
              backgroundColor: 'var(--accent-malicious-bg)',
              border: '1px solid var(--accent-malicious-border)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              flexShrink: 0,
            }}
          >
            <AlertOctagon size={22} color="var(--accent-malicious)" />
          </div>
          <div style={{ minWidth: 0 }}>
            <div style={{ fontSize: '11px', fontWeight: 600, color: 'var(--accent-malicious)', letterSpacing: '0.04em', textTransform: 'uppercase' }}>
              PhishGuard Protection
            </div>
            <h1 style={{ fontSize: '20px', fontWeight: 600, letterSpacing: '-0.3px', marginTop: '2px', color: 'var(--text-primary)' }}>
              {heading}
            </h1>
          </div>
        </div>

        {/* Clean destination pill */}
        <div
          style={{
            padding: '12px 14px',
            backgroundColor: 'var(--bg-primary)',
            border: '1px solid var(--border-subtle)',
            borderRadius: '10px',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '12px',
          }}
        >
          <div style={{ minWidth: 0 }}>
            <div style={{ fontSize: '13px', fontWeight: 600, fontFamily: 'monospace', color: '#FCA5A5', wordBreak: 'break-all' }}>
              {targetHost}
            </div>
            {targetUrl && targetUrl !== targetHost && (
              <div style={{ fontSize: '11px', color: 'var(--text-muted)', fontFamily: 'monospace', marginTop: '2px', wordBreak: 'break-all' }}>
                {targetUrl}
              </div>
            )}
          </div>
          <span
            className="tabular-nums"
            style={{
              fontSize: '11.5px',
              fontWeight: 600,
              color: 'var(--accent-malicious)',
              backgroundColor: 'var(--accent-malicious-bg)',
              border: '1px solid var(--accent-malicious-border)',
              padding: '3px 8px',
              borderRadius: '999px',
              flexShrink: 0,
            }}
          >
            {score}/100 · {classification}
          </span>
        </div>

        {/* Concise explanation */}
        <p style={{ fontSize: '13px', color: 'var(--text-secondary)', lineHeight: '1.55' }}>
          {actionReason}
        </p>

        {/* Primary CTA + clean disclosures */}
        <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap' }}>
          <button
            onClick={handleReturnToSafety}
            className="btn-primary"
            style={{ flex: '2 1 180px', padding: '10px 16px', fontSize: '13px' }}
          >
            <ArrowLeft size={15} /> Return to Safety
          </button>

          <button
            type="button"
            onClick={() => setShowDetails((prev) => !prev)}
            className="btn-secondary"
            style={{ flex: '1 1 120px', padding: '10px 14px' }}
          >
            {showDetails ? 'Hide details' : `Details${findings.length ? ` (${findings.length})` : ''}`}
            {showDetails ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
          </button>
        </div>

        {/* Expandable technical findings */}
        {showDetails && (
          <div
            style={{
              borderTop: '1px solid var(--border-subtle)',
              paddingTop: '14px',
              display: 'flex',
              flexDirection: 'column',
              gap: '8px',
            }}
          >
            {breakdown && breakdown.findingsTotal > 0 && (
              <div style={{ fontSize: '11.5px', color: 'var(--text-muted)' }}>
                Score basis: +{breakdown.findingsTotal}
                {breakdown.policyMultiplier !== 1 ? ` × ${breakdown.policyMultiplier}` : ''}
                {breakdown.severityFloor > breakdown.policyAdjusted ? ` → min ${breakdown.severityFloor}` : ''}
              </div>
            )}

            {findings.map((f, i) => (
              <div
                key={`${f.id}_${i}`}
                style={{
                  padding: '10px 12px',
                  backgroundColor: 'var(--bg-primary)',
                  border: '1px solid var(--border-subtle)',
                  borderRadius: '8px',
                  fontSize: '12px',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', gap: '8px', fontWeight: 500, color: 'var(--text-primary)' }}>
                  <span>{f.title}</span>
                  {f.scoreContribution > 0 && (
                    <span className="tabular-nums" style={{ color: 'var(--accent-malicious)' }}>
                      +{f.scoreContribution}
                    </span>
                  )}
                </div>
                <div style={{ fontSize: '11.5px', color: 'var(--text-secondary)', marginTop: '3px' }}>
                  {f.explanation}
                </div>
                <div style={{ fontSize: '11px', fontFamily: 'monospace', color: 'var(--text-muted)', marginTop: '4px', wordBreak: 'break-all' }}>
                  {f.evidence}
                </div>
                {f.category && (
                  <div style={{ fontSize: '10.5px', color: 'var(--text-muted)', marginTop: '4px' }}>
                    {CATEGORY_LABELS[f.category]} · {f.severity}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        {/* Quiet advanced override footer */}
        <div style={{ borderTop: '1px solid var(--border-subtle)', paddingTop: '12px' }}>
          <button
            type="button"
            onClick={() => setShowAdvanced((prev) => !prev)}
            style={{
              background: 'none',
              border: 'none',
              color: 'var(--text-muted)',
              fontSize: '11.5px',
              cursor: 'pointer',
              padding: 0,
            }}
          >
            {showAdvanced ? 'Hide advanced options' : 'Advanced options...'}
          </button>

          {showAdvanced && (
            <div style={{ marginTop: '10px', display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
              <button
                onClick={handleProceedUnsafe}
                disabled={!targetUrl}
                className="btn-danger"
                style={{ fontSize: '12px', padding: '6px 12px' }}
              >
                Proceed anyway (unsafe)
              </button>

              {!allowlistDone ? (
                <button
                  onClick={handleAddToAllowlist}
                  className="btn-secondary"
                  style={{ fontSize: '12px', padding: '6px 12px' }}
                >
                  <ShieldCheck size={13} color="var(--accent-safe)" /> Trust domain
                </button>
              ) : (
                <span style={{ fontSize: '12px', color: 'var(--accent-safe)', display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                  <CheckCircle size={13} /> Added to allowlist
                </span>
              )}

              {!targetUrl && (
                <span style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                  Invalid destination URL; bypass disabled.
                </span>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
