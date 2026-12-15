import React, { useState } from 'react';
import { ChevronDown, ChevronUp } from 'lucide-react';
import { Finding, FindingCategory, FindingSeverity } from '../../types';
import { CATEGORY_LABELS } from '../../engine/rule-metadata';

interface FindingsListProps {
  findings: Finding[];
}

export const FindingsList: React.FC<FindingsListProps> = ({ findings }) => {
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const toggleExpand = (id: string) => {
    setExpandedId((prev) => (prev === id ? null : id));
  };

  const getSeverityDot = (severity: FindingSeverity) => {
    switch (severity) {
      case 'critical':
      case 'high':
        return 'var(--accent-malicious)';
      case 'medium':
        return 'var(--accent-suspicious)';
      case 'low':
        return '#60A5FA';
      default:
        return 'var(--text-muted)';
    }
  };

  if (!findings || findings.length === 0) {
    return (
      <div style={{ fontSize: '12px', color: 'var(--text-muted)', padding: '6px 2px' }}>
        No suspicious indicators detected on this page.
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
      <div style={{ fontSize: '11px', fontWeight: 500, color: 'var(--text-muted)', paddingLeft: '2px' }}>
        Signals ({findings.length})
      </div>

      <div
        style={{
          backgroundColor: 'var(--bg-card)',
          border: '1px solid var(--border-subtle)',
          borderRadius: '10px',
          overflow: 'hidden',
        }}
      >
        {findings.map((f, idx) => {
          const uniqueKey = `${f.id}_${idx}`;
          const isExpanded = expandedId === uniqueKey;
          const dotColor = getSeverityDot(f.severity);

          return (
            <div
              key={uniqueKey}
              style={{
                padding: '10px 12px',
                cursor: 'pointer',
                borderTop: idx > 0 ? '1px solid var(--border-subtle)' : 'none',
              }}
              onClick={() => toggleExpand(uniqueKey)}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', minWidth: 0 }}>
                  <span
                    style={{
                      width: '6px',
                      height: '6px',
                      borderRadius: '50%',
                      backgroundColor: dotColor,
                      flexShrink: 0,
                    }}
                  />
                  <span
                    style={{
                      fontWeight: 500,
                      fontSize: '12.5px',
                      color: 'var(--text-primary)',
                      whiteSpace: 'nowrap',
                      textOverflow: 'ellipsis',
                      overflow: 'hidden',
                    }}
                    title={f.title}
                  >
                    {f.title}
                  </span>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flexShrink: 0 }}>
                  {f.scoreContribution > 0 && (
                    <span className="tabular-nums" style={{ fontSize: '11px', color: dotColor, fontWeight: 600 }}>
                      +{f.scoreContribution}
                    </span>
                  )}
                  {isExpanded ? (
                    <ChevronUp size={13} color="var(--text-muted)" />
                  ) : (
                    <ChevronDown size={13} color="var(--text-muted)" />
                  )}
                </div>
              </div>

              {isExpanded && (
                <div
                  style={{
                    marginTop: '8px',
                    paddingTop: '8px',
                    borderTop: '1px solid var(--border-subtle)',
                    fontSize: '11.5px',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '6px',
                    color: 'var(--text-secondary)',
                  }}
                >
                  <p>{f.explanation}</p>
                  <code
                    style={{
                      display: 'block',
                      backgroundColor: 'var(--bg-primary)',
                      padding: '6px 8px',
                      borderRadius: '6px',
                      border: '1px solid var(--border-subtle)',
                      fontFamily: 'monospace',
                      fontSize: '11px',
                      color: 'var(--text-primary)',
                      wordBreak: 'break-all',
                    }}
                  >
                    {f.evidence}
                  </code>
                  <div style={{ fontSize: '10.5px', color: 'var(--text-muted)' }}>
                    {CATEGORY_LABELS[(f.category ?? 'context') as FindingCategory]} · {f.severity}
                    {f.limitations ? ` — ${f.limitations}` : ''}
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
};
