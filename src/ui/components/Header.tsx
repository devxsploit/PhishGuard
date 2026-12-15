import React from 'react';
import { ShieldAlert, ShieldCheck, Settings as SettingsIcon } from 'lucide-react';

interface HeaderProps {
  protectionEnabled: boolean;
  onToggleProtection: (enabled: boolean) => void;
  onOpenSettings?: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  protectionEnabled,
  onToggleProtection,
  onOpenSettings,
}) => {
  return (
    <header
      style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        padding: '12px 16px',
        borderBottom: '1px solid var(--border-subtle)',
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
        {protectionEnabled ? (
          <ShieldCheck size={18} color="var(--accent-safe)" />
        ) : (
          <ShieldAlert size={18} color="var(--accent-suspicious)" />
        )}
        <span style={{ fontWeight: 600, fontSize: '13.5px', letterSpacing: '-0.2px', color: 'var(--text-primary)' }}>
          PhishGuard
        </span>
      </div>

      <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
        <label
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: '6px',
            cursor: 'pointer',
            position: 'relative',
          }}
          title={protectionEnabled ? 'Protection active' : 'Protection paused'}
        >
          <span style={{ fontSize: '11px', color: protectionEnabled ? 'var(--text-secondary)' : 'var(--accent-suspicious)' }}>
            {protectionEnabled ? 'Active' : 'Paused'}
          </span>
          <input
            type="checkbox"
            checked={protectionEnabled}
            onChange={(e) => onToggleProtection(e.target.checked)}
            style={{ position: 'absolute', opacity: 0, width: 0, height: 0 }}
            aria-label="Toggle PhishGuard Protection"
          />
          <div
            style={{
              width: '30px',
              height: '17px',
              backgroundColor: protectionEnabled ? 'var(--accent-safe)' : 'rgba(255,255,255,0.16)',
              borderRadius: '999px',
              position: 'relative',
              transition: 'background-color 0.18s ease',
            }}
          >
            <div
              style={{
                width: '13px',
                height: '13px',
                backgroundColor: '#FFFFFF',
                borderRadius: '50%',
                position: 'absolute',
                top: '2px',
                left: protectionEnabled ? '15px' : '2px',
                transition: 'left 0.18s ease',
              }}
            />
          </div>
        </label>

        {onOpenSettings && (
          <button
            onClick={onOpenSettings}
            style={{
              background: 'transparent',
              border: 'none',
              color: 'var(--text-muted)',
              cursor: 'pointer',
              padding: '4px',
              borderRadius: '6px',
              display: 'flex',
              alignItems: 'center',
              transition: 'color 0.15s ease',
            }}
            title="Settings"
            aria-label="Open Settings"
          >
            <SettingsIcon size={15} />
          </button>
        )}
      </div>
    </header>
  );
};
