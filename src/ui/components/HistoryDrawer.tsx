import React from 'react';
import { Trash2 } from 'lucide-react';
import { ScanResult } from '../../types';

interface HistoryDrawerProps {
  history: ScanResult[];
  onClearHistory: () => void;
  onSelectScan?: (scan: ScanResult) => void;
}

export const HistoryDrawer: React.FC<HistoryDrawerProps> = ({
  history,
  onClearHistory,
  onSelectScan,
}) => {
  const formatTime = (ts: number) => {
    return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  };

  const getScoreColor = (score: number) => {
    if (score >= 50) return 'var(--accent-malicious)';
    if (score >= 25) return 'var(--accent-suspicious)';
    return 'var(--accent-safe)';
  };

  if (!history || history.length === 0) {
    return (
      <div style={{ padding: '24px 0', textAlign: 'center', color: 'var(--text-muted)', fontSize: '12px' }}>
        No recent scans yet.
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <span style={{ fontSize: '11px', fontWeight: 500, color: 'var(--text-muted)' }}>
          Recent ({history.length})
        </span>
        <button
          onClick={onClearHistory}
          style={{
            background: 'none',
            border: 'none',
            color: 'var(--text-muted)',
            cursor: 'pointer',
            fontSize: '11px',
            display: 'inline-flex',
            alignItems: 'center',
            gap: '4px',
          }}
          title="Clear history"
        >
          <Trash2 size={11} />
          Clear
        </button>
      </div>

      <div
        style={{
          backgroundColor: 'var(--bg-card)',
          border: '1px solid var(--border-subtle)',
          borderRadius: '10px',
          overflow: 'hidden',
          maxHeight: '280px',
          overflowY: 'auto',
        }}
      >
        {history.map((item, idx) => {
          const scoreColor = getScoreColor(item.score);
          return (
            <div
              key={item.id}
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                padding: '9px 12px',
                borderTop: idx > 0 ? '1px solid var(--border-subtle)' : 'none',
                fontSize: '12px',
                cursor: onSelectScan ? 'pointer' : 'default',
              }}
              onClick={() => onSelectScan && onSelectScan(item)}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', minWidth: 0 }}>
                <span
                  style={{
                    width: '6px',
                    height: '6px',
                    borderRadius: '50%',
                    backgroundColor: scoreColor,
                    flexShrink: 0,
                  }}
                />
                <span
                  style={{
                    color: 'var(--text-primary)',
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    whiteSpace: 'nowrap',
                    maxWidth: '190px',
                  }}
                  title={item.hostname}
                >
                  {item.hostname}
                </span>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexShrink: 0 }}>
                <span style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                  {formatTime(item.timestamp)}
                </span>
                <span className="tabular-nums" style={{ fontSize: '11.5px', fontWeight: 600, color: scoreColor }}>
                  {item.score}
                </span>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
