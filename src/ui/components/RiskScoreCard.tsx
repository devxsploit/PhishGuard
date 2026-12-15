import React, { useState } from 'react';
import { ShieldCheck, AlertTriangle, AlertOctagon, HelpCircle, Copy, Check, ChevronDown, ChevronUp, RefreshCw } from 'lucide-react';
import { ScanResult } from '../../types';

interface RiskScoreCardProps {
  scanResult: ScanResult;
  onRescan?: () => void;
  scanning?: boolean;
}

export const RiskScoreCard: React.FC<RiskScoreCardProps> = ({ scanResult, onRescan, scanning }) => {
  const [copied, setCopied] = useState(false);
  const [showDetails, setShowDetails] = useState(false);

  const handleCopy = () => {
    navigator.clipboard.writeText(scanResult.hostname);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const getTheme = () => {
    switch (scanResult.classification) {
      case 'Safe':
        return {
          color: 'var(--accent-safe)',
          bg: 'var(--accent-safe-bg)',
          border: 'var(--accent-safe-border)',
          icon: <ShieldCheck size={20} color="var(--accent-safe)" />,
          label: scanResult.isAllowlisted ? 'Trusted' : 'Safe',
        };
      case 'Suspicious':
        return {
          color: 'var(--accent-suspicious)',
          bg: 'var(--accent-suspicious-bg)',
          border: 'var(--accent-suspicious-border)',
          icon: <AlertTriangle size={20} color="var(--accent-suspicious)" />,
          label: 'Suspicious',
        };
      case 'Malicious':
        return {
          color: 'var(--accent-malicious)',
          bg: 'var(--accent-malicious-bg)',
          border: 'var(--accent-malicious-border)',
          icon: <AlertOctagon size={20} color="var(--accent-malicious)" />,
          label: scanResult.score >= 80 ? 'Very High Risk' : 'High Risk',
        };
      default:
        return {
          color: 'var(--accent-unknown)',
          bg: 'var(--accent-unknown-bg)',
          border: 'var(--border-subtle)',
          icon: <HelpCircle size={20} color="var(--accent-unknown)" />,
          label: 'Unknown',
        };
    }
  };

  const theme = getTheme();

  return (
    <div
      className="card"
      style={{
        padding: '16px',
        display: 'flex',
        flexDirection: 'column',
        gap: '12px',
      }}
    >
      {/* Status + Score row */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '10px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', minWidth: 0 }}>
          <div
            style={{
              width: '36px',
              height: '36px',
              borderRadius: '10px',
              backgroundColor: theme.bg,
              border: `1px solid ${theme.border}`,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              flexShrink: 0,
            }}
          >
            {theme.icon}
          </div>
          <div style={{ minWidth: 0 }}>
            <div style={{ fontWeight: 600, fontSize: '15px', color: 'var(--text-primary)', lineHeight: 1.25 }}>
              {theme.label}
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '4px', marginTop: '2px' }}>
              <span
                style={{
                  fontSize: '12px',
                  color: 'var(--text-secondary)',
                  overflow: 'hidden',
                  textOverflow: 'ellipsis',
                  whiteSpace: 'nowrap',
                  maxWidth: '175px',
                }}
                title={scanResult.hostname}
              >
                {scanResult.hostname}
              </span>
              <button
                onClick={handleCopy}
                style={{
                  background: 'none',
                  border: 'none',
                  color: 'var(--text-muted)',
                  cursor: 'pointer',
                  padding: '2px',
                  display: 'inline-flex',
                }}
                title="Copy hostname"
                aria-label="Copy Hostname"
              >
                {copied ? <Check size={11} color="var(--accent-safe)" /> : <Copy size={11} />}
              </button>
            </div>
          </div>
        </div>

        {/* Minimal tabular score badge + rescan */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flexShrink: 0 }}>
          <span
            className="tabular-nums"
            style={{
              fontSize: '12px',
              fontWeight: 600,
              color: theme.color,
              backgroundColor: theme.bg,
              border: `1px solid ${theme.border}`,
              padding: '3px 8px',
              borderRadius: '999px',
            }}
            title={`Risk score ${scanResult.score} out of 100`}
          >
            {scanResult.score}/100
          </span>
          {onRescan && (
            <button
              onClick={onRescan}
              disabled={scanning}
              style={{
                background: 'transparent',
                border: '1px solid var(--border-subtle)',
                color: 'var(--text-secondary)',
                cursor: scanning ? 'not-allowed' : 'pointer',
                width: '26px',
                height: '26px',
                borderRadius: '7px',
                display: 'inline-flex',
                alignItems: 'center',
                justifyContent: 'center',
              }}
              title="Rescan page"
              aria-label="Scan Current Page"
            >
              <RefreshCw size={12} className={scanning ? 'animate-spin' : ''} />
            </button>
          )}
        </div>
      </div>

      {/* Single concise advice line */}
      <div style={{ fontSize: '12px', color: 'var(--text-secondary)', lineHeight: '1.45' }}>
        {scanResult.recommendedAction}
      </div>

      {/* Subtle expandable technical details */}
      <div>
        <button
          type="button"
          onClick={() => setShowDetails((prev) => !prev)}
          style={{
            background: 'none',
            border: 'none',
            padding: 0,
            color: 'var(--text-muted)',
            fontSize: '11px',
            cursor: 'pointer',
            display: 'inline-flex',
            alignItems: 'center',
            gap: '4px',
          }}
        >
          {showDetails ? 'Hide details' : 'Details'}
          {showDetails ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
        </button>

        {showDetails && (
          <div
            style={{
              marginTop: '8px',
              paddingTop: '8px',
              borderTop: '1px solid var(--border-subtle)',
              fontSize: '11px',
              color: 'var(--text-muted)',
              display: 'flex',
              flexDirection: 'column',
              gap: '4px',
            }}
          >
            <div>
              Strength: <span style={{ color: 'var(--text-secondary)' }}>{scanResult.evidenceStrength}</span> ·{' '}
              {scanResult.scanDurationMs}ms
              {scanResult.mlAssessment && !scanResult.isAllowlisted && (
                <> · ML: <span style={{ color: 'var(--text-secondary)' }}>{Math.round(scanResult.mlAssessment.probability * 100)}%</span></>
              )}
            </div>
            {scanResult.scoreBreakdown && scanResult.scoreBreakdown.findingsTotal > 0 && (
              <div>
                Score: +{scanResult.scoreBreakdown.findingsTotal}
                {scanResult.scoreBreakdown.policyMultiplier !== 1 && ` × ${scanResult.scoreBreakdown.policyMultiplier}`}
                {scanResult.scoreBreakdown.severityFloor > scanResult.scoreBreakdown.policyAdjusted &&
                  ` → min ${scanResult.scoreBreakdown.severityFloor}`}
              </div>
            )}
            {scanResult.reputation && (
              <div>
                Reputation:{' '}
                <span style={{ color: 'var(--text-secondary)' }}>
                  {scanResult.reputation.detail || scanResult.reputation.state}
                </span>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
