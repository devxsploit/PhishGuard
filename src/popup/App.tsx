import React, { useEffect, useState } from 'react';
import { RefreshCw, AlertCircle, ShieldOff } from 'lucide-react';
import { ExtensionMessage, MessageResponse, ScanResult } from '../types';
import { Header } from '../ui/components/Header';
import { RiskScoreCard } from '../ui/components/RiskScoreCard';
import { FindingsList } from '../ui/components/FindingsList';
import { HistoryDrawer } from '../ui/components/HistoryDrawer';

type PopupTab = 'overview' | 'activity';

export const App: React.FC = () => {
  const [loading, setLoading] = useState<boolean>(true);
  const [scanning, setScanning] = useState<boolean>(false);
  const [activeTab, setActiveTab] = useState<PopupTab>('overview');
  const [protectionEnabled, setProtectionEnabled] = useState<boolean>(true);
  const [currentScan, setCurrentScan] = useState<ScanResult | null>(null);
  const [isSupportedPage, setIsSupportedPage] = useState<boolean>(true);
  const [unsupportedReason, setUnsupportedReason] = useState<string>('');
  const [loadFailed, setLoadFailed] = useState<boolean>(false);
  const [history, setHistory] = useState<ScanResult[]>([]);

  useEffect(() => {
    void loadPageStatus().then(loadHistory);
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

  const loadPageStatus = async () => {
    setLoading(true);
    const res = await sendMessageAsync<any>({ type: 'GET_CURRENT_TAB_STATUS' });

    if (res.success && res.data) {
      if (res.data.protectionEnabled !== undefined) {
        setProtectionEnabled(res.data.protectionEnabled);
      }
      if (!res.data.supported) {
        setIsSupportedPage(false);
        setLoadFailed(false);
        setUnsupportedReason(res.data.reason || 'This page cannot be scanned.');
        setCurrentScan(null);
      } else {
        setIsSupportedPage(true);
        setLoadFailed(false);
        setCurrentScan(res.data.scanResult || null);
      }
    } else {
      setIsSupportedPage(false);
      setLoadFailed(true);
      setUnsupportedReason(res.error || 'Could not inspect active tab.');
      setCurrentScan(null);
    }
    setLoading(false);
  };

  const loadHistory = async () => {
    const res = await sendMessageAsync<ScanResult[]>({ type: 'GET_HISTORY' });
    if (res.success && Array.isArray(res.data)) {
      setHistory(res.data);
    }
  };

  const handleToggleProtection = async (enabled: boolean) => {
    setProtectionEnabled(enabled);
    await sendMessageAsync({
      type: 'UPDATE_SETTINGS',
      payload: { protectionEnabled: enabled },
    });
  };

  const handleRescan = async () => {
    setScanning(true);
    await loadPageStatus();
    await loadHistory();
    setScanning(false);
  };

  const handleClearHistory = async () => {
    await sendMessageAsync({ type: 'CLEAR_HISTORY' });
    setHistory([]);
  };

  const handleOpenSettings = () => {
    if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.openOptionsPage) {
      chrome.runtime.openOptionsPage();
    } else {
      window.open('settings.html', '_blank');
    }
  };

  return (
    <div
      style={{
        width: '360px',
        minHeight: '360px',
        maxHeight: '540px',
        display: 'flex',
        flexDirection: 'column',
        backgroundColor: 'var(--bg-primary)',
      }}
    >
      <Header
        protectionEnabled={protectionEnabled}
        onToggleProtection={handleToggleProtection}
        onOpenSettings={handleOpenSettings}
      />

      {/* Minimal segmented switcher */}
      <div style={{ padding: '12px 16px 0' }}>
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: '1fr 1fr',
            padding: '3px',
            backgroundColor: 'var(--bg-secondary)',
            border: '1px solid var(--border-subtle)',
            borderRadius: '9px',
          }}
        >
          {(['overview', 'activity'] as PopupTab[]).map((tab) => {
            const active = activeTab === tab;
            return (
              <button
                key={tab}
                type="button"
                onClick={() => setActiveTab(tab)}
                style={{
                  padding: '5px 8px',
                  fontSize: '12px',
                  fontWeight: active ? 600 : 500,
                  borderRadius: '6px',
                  border: 'none',
                  cursor: 'pointer',
                  backgroundColor: active ? 'var(--bg-hover)' : 'transparent',
                  color: active ? 'var(--text-primary)' : 'var(--text-muted)',
                  transition: 'all 0.15s ease',
                }}
              >
                {tab === 'overview' ? 'Overview' : `Activity${history.length ? ` (${history.length})` : ''}`}
              </button>
            );
          })}
        </div>
      </div>

      <main
        style={{
          padding: '12px 16px 16px',
          flex: 1,
          overflowY: 'auto',
          display: 'flex',
          flexDirection: 'column',
          gap: '12px',
        }}
      >
        {!protectionEnabled && (
          <div
            style={{
              padding: '8px 10px',
              backgroundColor: 'var(--accent-suspicious-bg)',
              border: '1px solid var(--accent-suspicious-border)',
              borderRadius: '8px',
              color: 'var(--accent-suspicious)',
              fontSize: '11.5px',
              display: 'flex',
              alignItems: 'center',
              gap: '8px',
            }}
          >
            <ShieldOff size={14} />
            <span>Protection is paused.</span>
          </div>
        )}

        {activeTab === 'overview' ? (
          <>
            {loading && (
              <div style={{ padding: '44px 0', textAlign: 'center', color: 'var(--text-muted)', fontSize: '12px' }}>
                <RefreshCw size={18} className="animate-spin" style={{ margin: '0 auto 8px' }} />
                <div>Checking page...</div>
              </div>
            )}

            {!loading && !isSupportedPage && (
              <div
                className="card"
                style={{
                  padding: '22px 16px',
                  textAlign: 'center',
                  display: 'flex',
                  flexDirection: 'column',
                  alignItems: 'center',
                  gap: '6px',
                }}
              >
                <AlertCircle size={20} color="var(--text-muted)" />
                <div style={{ fontWeight: 500, fontSize: '13px', color: 'var(--text-primary)' }}>
                  {loadFailed ? 'Scan Unavailable' : 'Browser System Page'}
                </div>
                <div style={{ fontSize: '11.5px', color: 'var(--text-muted)', lineHeight: '1.4' }}>
                  {unsupportedReason}
                </div>
              </div>
            )}

            {!loading && isSupportedPage && currentScan && (
              <>
                <RiskScoreCard scanResult={currentScan} onRescan={handleRescan} scanning={scanning} />
                <FindingsList findings={currentScan.findings} />
              </>
            )}
          </>
        ) : (
          <HistoryDrawer history={history} onClearHistory={handleClearHistory} />
        )}
      </main>
    </div>
  );
};
