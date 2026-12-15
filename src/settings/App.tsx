import React, { useEffect, useState } from 'react';
import { Shield, Trash2, Plus, Check, AlertCircle } from 'lucide-react';
import { AllowlistEntry, ExtensionMessage, MessageResponse, StrictnessPolicy, UserSettings } from '../types';
import { DEFAULT_SETTINGS, validateAllowlistDomain } from '../storage';

const Toggle: React.FC<{
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: string;
}> = ({ checked, onChange, label }) => (
  <label style={{ display: 'inline-flex', alignItems: 'center', cursor: 'pointer', position: 'relative', flexShrink: 0 }}>
    <input
      type="checkbox"
      checked={checked}
      onChange={(e) => onChange(e.target.checked)}
      style={{ position: 'absolute', opacity: 0, width: 0, height: 0 }}
      aria-label={label}
    />
    <div
      style={{
        width: '34px',
        height: '19px',
        backgroundColor: checked ? 'var(--accent-safe)' : 'rgba(255,255,255,0.16)',
        borderRadius: '999px',
        position: 'relative',
        transition: 'background-color 0.18s ease',
      }}
    >
      <div
        style={{
          width: '15px',
          height: '15px',
          backgroundColor: '#FFFFFF',
          borderRadius: '50%',
          position: 'absolute',
          top: '2px',
          left: checked ? '17px' : '2px',
          transition: 'left 0.18s ease',
        }}
      />
    </div>
  </label>
);

export const App: React.FC = () => {
  const [settings, setSettings] = useState<UserSettings>(DEFAULT_SETTINGS);
  const [saveStatus, setSaveStatus] = useState<string>('');
  const [newDomain, setNewDomain] = useState<string>('');
  const [newComment, setNewComment] = useState<string>('');
  const [allowlistError, setAllowlistError] = useState<string>('');

  useEffect(() => {
    loadSettings();
  }, []);

  const sendMessageAsync = async <T,>(msg: ExtensionMessage): Promise<MessageResponse<T>> => {
    return new Promise((resolve) => {
      if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
        chrome.runtime.sendMessage(msg, (response) => {
          if (chrome.runtime.lastError) {
            resolve({ success: false, error: chrome.runtime.lastError.message || 'Messaging failed' });
          } else {
            resolve(response || { success: false, error: 'Empty response' });
          }
        });
      } else {
        resolve({ success: false, error: 'Extension runtime unavailable' });
      }
    });
  };

  const loadSettings = async () => {
    const res = await sendMessageAsync<UserSettings>({ type: 'GET_SETTINGS' });
    if (res.success && res.data) {
      setSettings(res.data);
    }
  };

  const requestOptionalOrigin = async (origin: string): Promise<boolean> => {
    if (typeof chrome !== 'undefined' && chrome.permissions && chrome.permissions.request) {
      return new Promise((resolve) => {
        chrome.permissions.request({ origins: [origin] }, (granted) => {
          if (chrome.runtime.lastError) {
            resolve(false);
          } else {
            resolve(Boolean(granted));
          }
        });
      });
    }
    return true;
  };

  const handleUpdate = async (updates: Partial<UserSettings>) => {
    if (updates.externalReputationEnabled === true) {
      const granted = await requestOptionalOrigin('https://safebrowsing.googleapis.com/*');
      if (!granted) {
        setSaveStatus('Permission declined');
        setTimeout(() => setSaveStatus(''), 2500);
        return;
      }
    }
    if (updates.rdapLookupEnabled === true) {
      const granted = await requestOptionalOrigin('https://rdap.org/*');
      if (!granted) {
        setSaveStatus('Permission declined');
        setTimeout(() => setSaveStatus(''), 2500);
        return;
      }
    }

    const updatedSettings = { ...settings, ...updates };
    setSettings(updatedSettings);

    const res = await sendMessageAsync<UserSettings>({
      type: 'UPDATE_SETTINGS',
      payload: updates,
    });

    if (res.success) {
      setSaveStatus('Saved');
      setTimeout(() => setSaveStatus(''), 2000);
    }
  };

  const handleAddAllowlist = async (e: React.FormEvent) => {
    e.preventDefault();
    setAllowlistError('');

    const validation = validateAllowlistDomain(newDomain);
    if (!validation.isValid) {
      setAllowlistError(validation.error || 'Invalid domain format.');
      return;
    }

    const res = await sendMessageAsync<AllowlistEntry>({
      type: 'ADD_ALLOWLIST',
      payload: { domain: validation.normalized, comment: newComment },
    });

    if (res.success && res.data) {
      setSettings((prev) => ({
        ...prev,
        allowlist: [...prev.allowlist, res.data as AllowlistEntry],
      }));
      setNewDomain('');
      setNewComment('');
      setSaveStatus('Added');
      setTimeout(() => setSaveStatus(''), 2000);
    } else if (!res.success && res.error === 'Extension runtime unavailable') {
      const mockEntry: AllowlistEntry = {
        id: `allow_${Date.now()}`,
        domain: validation.normalized,
        addedAt: Date.now(),
        comment: newComment.trim() || undefined,
      };
      setSettings((prev) => ({
        ...prev,
        allowlist: [...prev.allowlist, mockEntry],
      }));
      setNewDomain('');
      setNewComment('');
      setSaveStatus('Added');
      setTimeout(() => setSaveStatus(''), 2000);
    } else {
      setAllowlistError(res.error || 'Failed to add domain.');
    }
  };

  const handleRemoveAllowlist = async (domain: string) => {
    const res = await sendMessageAsync({
      type: 'REMOVE_ALLOWLIST',
      payload: { domain },
    });

    if (res.success) {
      setSettings((prev) => ({
        ...prev,
        allowlist: prev.allowlist.filter((e) => e.domain !== domain),
      }));
    }
  };

  const handleClearHistory = async () => {
    if (window.confirm('Clear all local scan history?')) {
      await sendMessageAsync({ type: 'CLEAR_HISTORY' });
      setSaveStatus('History cleared');
      setTimeout(() => setSaveStatus(''), 2000);
    }
  };

  const sectionLabelStyle: React.CSSProperties = {
    fontSize: '11px',
    fontWeight: 600,
    letterSpacing: '0.06em',
    textTransform: 'uppercase',
    color: 'var(--text-muted)',
    marginBottom: '8px',
    paddingLeft: '2px',
  };

  const groupStyle: React.CSSProperties = {
    backgroundColor: 'var(--bg-card)',
    border: '1px solid var(--border-subtle)',
    borderRadius: '12px',
    overflow: 'hidden',
  };

  const rowStyle: React.CSSProperties = {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: '16px',
    padding: '14px 16px',
  };

  const inputStyle: React.CSSProperties = {
    padding: '8px 11px',
    backgroundColor: 'var(--bg-primary)',
    border: '1px solid var(--border-subtle)',
    borderRadius: '8px',
    color: 'var(--text-primary)',
    fontSize: '12.5px',
  };

  return (
    <div style={{ maxWidth: '640px', margin: '0 auto', padding: '40px 20px 60px', minHeight: '100vh' }}>
      {/* Clean Header */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '28px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <Shield size={20} color="var(--accent-safe)" />
          <div>
            <h1 style={{ fontSize: '18px', fontWeight: 600, letterSpacing: '-0.3px' }}>
              PhishGuard Settings
            </h1>
            <p style={{ fontSize: '12.5px', color: 'var(--text-muted)' }}>
              Local-first protection, optional cloud checks, and trusted domains.
            </p>
          </div>
        </div>

        {saveStatus && (
          <span
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '5px',
              fontSize: '11.5px',
              color: 'var(--accent-safe)',
              backgroundColor: 'var(--accent-safe-bg)',
              border: '1px solid var(--accent-safe-border)',
              padding: '4px 10px',
              borderRadius: '999px',
            }}
          >
            <Check size={12} />
            {saveStatus}
          </span>
        )}
      </div>

      <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
        {/* Protection */}
        <section>
          <div style={sectionLabelStyle}>Protection</div>
          <div style={groupStyle}>
            <div style={rowStyle}>
              <div>
                <div style={{ fontSize: '13px', fontWeight: 500 }}>Real-time protection</div>
                <div style={{ fontSize: '12px', color: 'var(--text-muted)', marginTop: '2px' }}>
                  Check navigations and block high-risk phishing destinations.
                </div>
              </div>
              <Toggle
                checked={settings.protectionEnabled}
                onChange={(v) => handleUpdate({ protectionEnabled: v })}
                label="Toggle Protection Enabled"
              />
            </div>

            <div style={{ ...rowStyle, borderTop: '1px solid var(--border-subtle)', flexDirection: 'column', alignItems: 'stretch', gap: '10px' }}>
              <div>
                <div style={{ fontSize: '13px', fontWeight: 500 }}>Sensitivity</div>
                <div style={{ fontSize: '12px', color: 'var(--text-muted)', marginTop: '2px' }}>
                  Balanced avoids false positives on real websites.
                </div>
              </div>

              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(3, 1fr)',
                  padding: '3px',
                  backgroundColor: 'var(--bg-primary)',
                  border: '1px solid var(--border-subtle)',
                  borderRadius: '9px',
                  gap: '3px',
                }}
              >
                {[
                  { id: 'permissive', label: 'Permissive' },
                  { id: 'balanced', label: 'Balanced' },
                  { id: 'strict', label: 'Strict' },
                ].map((p) => {
                  const selected = settings.strictnessPolicy === p.id;
                  return (
                    <button
                      key={p.id}
                      type="button"
                      onClick={() => handleUpdate({ strictnessPolicy: p.id as StrictnessPolicy })}
                      style={{
                        padding: '6px 10px',
                        fontSize: '12px',
                        fontWeight: selected ? 600 : 500,
                        borderRadius: '6px',
                        border: 'none',
                        cursor: 'pointer',
                        backgroundColor: selected ? 'var(--bg-hover)' : 'transparent',
                        color: selected ? 'var(--text-primary)' : 'var(--text-muted)',
                      }}
                    >
                      {p.label}
                    </button>
                  );
                })}
              </div>
            </div>

            <div style={{ ...rowStyle, borderTop: '1px solid var(--border-subtle)' }}>
              <div>
                <div style={{ fontSize: '13px', fontWeight: 500 }}>Inline caution banner</div>
                <div style={{ fontSize: '12px', color: 'var(--text-muted)', marginTop: '2px' }}>
                  Show a subtle warning pill on unblocked suspicious login pages.
                </div>
              </div>
              <Toggle
                checked={settings.inlineCautionBannerEnabled !== false}
                onChange={(v) => handleUpdate({ inlineCautionBannerEnabled: v })}
                label="Toggle Inline Caution Banner"
              />
            </div>
          </div>
        </section>

        {/* Optional Cloud Checks */}
        <section>
          <div style={sectionLabelStyle}>Optional Cloud Checks</div>
          <div style={groupStyle}>
            <div style={rowStyle}>
              <div>
                <div style={{ fontSize: '13px', fontWeight: 500 }}>Google Safe Browsing v4</div>
                <div style={{ fontSize: '12px', color: 'var(--text-muted)', marginTop: '2px' }}>
                  Uses your personal API key; query strings and tokens are stripped.
                </div>
              </div>
              <Toggle
                checked={settings.externalReputationEnabled}
                onChange={(v) => handleUpdate({ externalReputationEnabled: v })}
                label="Toggle External Reputation"
              />
            </div>

            {settings.externalReputationEnabled && (
              <div style={{ padding: '0 16px 14px' }}>
                <input
                  type="password"
                  placeholder="Google Cloud API key"
                  value={settings.googleSafeBrowsingApiKey || ''}
                  onChange={(e) => handleUpdate({ googleSafeBrowsingApiKey: e.target.value })}
                  style={{ ...inputStyle, width: '100%', fontFamily: 'monospace' }}
                />
              </div>
            )}

            <div style={{ ...rowStyle, borderTop: '1px solid var(--border-subtle)' }}>
              <div>
                <div style={{ fontSize: '13px', fontWeight: 500 }}>RDAP domain age check</div>
                <div style={{ fontSize: '12px', color: 'var(--text-muted)', marginTop: '2px' }}>
                  Flags domains registered under 30 days ago. Sends only the root domain.
                </div>
              </div>
              <Toggle
                checked={Boolean(settings.rdapLookupEnabled)}
                onChange={(v) => handleUpdate({ rdapLookupEnabled: v })}
                label="Toggle RDAP Domain Age Lookup"
              />
            </div>
          </div>
        </section>

        {/* Trusted Allowlist */}
        <section>
          <div style={sectionLabelStyle}>Trusted Domains ({settings.allowlist.length})</div>
          <div style={groupStyle}>
            <form
              onSubmit={handleAddAllowlist}
              style={{ display: 'flex', gap: '8px', padding: '14px 16px', flexWrap: 'wrap' }}
            >
              <input
                type="text"
                placeholder="e.g. internal.company.com"
                value={newDomain}
                onChange={(e) => setNewDomain(e.target.value)}
                style={{ ...inputStyle, flex: '2 1 180px' }}
              />
              <input
                type="text"
                placeholder="Note (optional)"
                value={newComment}
                onChange={(e) => setNewComment(e.target.value)}
                style={{ ...inputStyle, flex: '1 1 130px' }}
              />
              <button type="submit" className="btn-primary">
                <Plus size={13} /> Add
              </button>
            </form>

            {allowlistError && (
              <div style={{ padding: '0 16px 12px', color: '#FCA5A5', fontSize: '12px', display: 'flex', alignItems: 'center', gap: '6px' }}>
                <AlertCircle size={13} /> {allowlistError}
              </div>
            )}

            {settings.allowlist.length === 0 ? (
              <div style={{ padding: '12px 16px', borderTop: '1px solid var(--border-subtle)', color: 'var(--text-muted)', fontSize: '12px' }}>
                No trusted domains added.
              </div>
            ) : (
              settings.allowlist.map((entry) => (
                <div
                  key={entry.id}
                  style={{
                    ...rowStyle,
                    padding: '10px 16px',
                    borderTop: '1px solid var(--border-subtle)',
                  }}
                >
                  <div>
                    <span style={{ fontSize: '12.5px', fontWeight: 500 }}>{entry.domain}</span>
                    {entry.comment && (
                      <span style={{ fontSize: '11.5px', color: 'var(--text-muted)', marginLeft: '8px' }}>
                        {entry.comment}
                      </span>
                    )}
                  </div>
                  <button
                    onClick={() => handleRemoveAllowlist(entry.domain)}
                    style={{
                      background: 'none',
                      border: 'none',
                      color: 'var(--text-muted)',
                      cursor: 'pointer',
                      padding: '4px',
                      display: 'inline-flex',
                    }}
                    title="Remove domain"
                    aria-label={`Remove ${entry.domain}`}
                  >
                    <Trash2 size={14} />
                  </button>
                </div>
              ))
            )}
          </div>
        </section>

        {/* Data */}
        <section>
          <div style={sectionLabelStyle}>Data</div>
          <div style={groupStyle}>
            <div style={rowStyle}>
              <div>
                <div style={{ fontSize: '13px', fontWeight: 500 }}>Local scan history</div>
                <div style={{ fontSize: '12px', color: 'var(--text-muted)', marginTop: '2px' }}>
                  Stored locally in your browser; never uploaded.
                </div>
              </div>
              <button onClick={handleClearHistory} className="btn-secondary">
                Clear history
              </button>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
};
