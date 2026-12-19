import { ScanOrchestrator } from '../engine/scan-orchestrator';
import { addSessionDnrBypass, syncDnrPolicies } from './dnr-manager';
import { shouldBlockNavigation } from './navigation-policy';
import { buildWarningPageUrl } from './warning-payload';
import { storageManager } from '../storage';
import { DomSignals, ExtensionMessage, MessageResponse, ScanResult, UserSettings } from '../types';

const orchestrator = new ScanOrchestrator();

// In-memory set of URLs temporarily bypassed by the user in this browser session
const sessionBypasses = new Set<string>();

/**
 * Initializes session bypasses from chrome.storage.session if available.
 */
async function initSessionBypasses(): Promise<void> {
  if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.session) {
    try {
      const res = await chrome.storage.session.get('bypassed_urls');
      if (Array.isArray(res?.bypassed_urls)) {
        res.bypassed_urls.forEach((u: string) => sessionBypasses.add(u));
      }
    } catch {
      // Ignore session storage errors
    }
  }
}
initSessionBypasses();

async function initDnr(): Promise<void> {
  try {
    const storage = await storageManager.getStorage();
    await syncDnrPolicies(storage.settings);
  } catch {
    // Non-fatal in unit-test environments without chrome.declarativeNetRequest
  }
}
initDnr();

if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.onInstalled) {
  chrome.runtime.onInstalled.addListener(() => {
    initDnr();
  });
}
if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.onStartup) {
  chrome.runtime.onStartup.addListener(() => {
    initDnr();
  });
}

/** Compact, privacy-safe host for diagnostics (never the full URL or query string). */
function safeHostForLog(urlStr: string): string {
  try {
    return new URL(urlStr).hostname;
  } catch {
    return 'unparseable host';
  }
}

/** Rejects non-HTTP(S) and malformed URLs before any scan work is done. */
function isScannableHttpUrl(value: unknown): value is string {
  if (typeof value !== 'string' || value.length === 0 || value.length > 8192) return false;
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

// Prevents repeated redirection of the same tab to the same warning target.
const recentlyBlocked = new Map<number, { url: string; timestamp: number }>();

/**
 * Redirects a tab to the warning page at most once per target URL per 10 seconds, so a
 * page with repeatedly mutating DOM cannot trigger a redirect storm.
 */
function blockTab(tabId: number, result: ScanResult): void {
  const key = normalizeBypassKey(result.url);
  const now = Date.now();
  const last = recentlyBlocked.get(tabId);
  if (last && last.url === key && now - last.timestamp < 10000) {
    return;
  }

  const warningUrl = buildWarningPageUrl(chrome.runtime.getURL('warning.html'), tabId, result);
  if (!warningUrl) {
    console.warn('[PhishGuard SW] Refusing to build a warning redirect for an unsupported target scheme.');
    return;
  }

  recentlyBlocked.set(tabId, { url: key, timestamp: now });
  chrome.tabs.update(tabId, { url: warningUrl });
}

/**
 * Normalizes a URL key for bypass matching (protocol + hostname + pathname).
 * Explicitly excludes query params to prevent bypass evasion, but scopes bypass strictly to the specific path.
 * DOES NOT wildcard the entire hostname.
 */
function normalizeBypassKey(urlStr: string): string {
  try {
    const parsed = new URL(urlStr);
    return `${parsed.protocol}//${parsed.hostname}${parsed.pathname}`;
  } catch {
    return urlStr.split('?')[0] || urlStr;
  }
}

/**
 * Checks if a specific URL has an active session bypass.
 * Does NOT permit domain-wide bypassing.
 */
async function isSessionBypassed(urlStr: string): Promise<boolean> {
  const key = normalizeBypassKey(urlStr);
  if (sessionBypasses.has(key) || sessionBypasses.has(urlStr)) return true;

  if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.session) {
    try {
      const res = await chrome.storage.session.get('bypassed_urls');
      if (Array.isArray(res?.bypassed_urls)) {
        return res.bypassed_urls.includes(key) || res.bypassed_urls.includes(urlStr);
      }
    } catch {
      // Fallback
    }
  }
  return false;
}

/**
 * Records a user-authorized temporary bypass for an intercepted URL.
 * Scoped strictly to the specific URL path; never silently whitelists the whole hostname.
 */
async function recordSessionBypass(urlStr: string): Promise<void> {
  const key = normalizeBypassKey(urlStr);
  sessionBypasses.add(key);
  sessionBypasses.add(urlStr);

  if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.session) {
    try {
      const arr = Array.from(sessionBypasses);
      await chrome.storage.session.set({ bypassed_urls: arr });
    } catch {
      // Fallback
    }
  }
}

/**
 * Queries active tab for fresh DOM signals, with fallback to programmatic injection
 * if the content script is not yet active in the tab.
 */
async function queryTabDomSignals(tabId: number): Promise<DomSignals | undefined> {
  return new Promise((resolve) => {
    let completed = false;
    const timeout = setTimeout(() => {
      if (!completed) {
        completed = true;
        console.debug(`[PhishGuard SW] DOM query timeout (1500ms) for tab ${tabId}`);
        resolve(undefined);
      }
    }, 1500);

    const done = (data?: DomSignals) => {
      if (!completed) {
        completed = true;
        clearTimeout(timeout);
        resolve(data);
      }
    };

    chrome.tabs.sendMessage(tabId, { type: 'INSPECT_PAGE_DOM' }, (r) => {
      if (!chrome.runtime.lastError && r && r.data) {
        console.debug(`[PhishGuard SW] Received fresh DOM signals from tab ${tabId}:`, {
          hasPassword: r.data.hasPasswordField,
          crossOrigin: r.data.hasCrossOriginForm,
          brandMismatch: !!r.data.brandMismatch,
          urgentPhrases: r.data.detectedUrgentPhrases?.length,
          hiddenIframe: r.data.hasHiddenIframe,
        });
        done(r.data);
        return;
      }

      console.debug(
        `[PhishGuard SW] Direct tabs.sendMessage failed for tab ${tabId} (${chrome.runtime.lastError?.message}), attempting dynamic injection...`
      );

      // If content script was not already loaded in this tab, inject dynamically
      if (typeof chrome !== 'undefined' && chrome.scripting && chrome.scripting.executeScript) {
        chrome.scripting.executeScript(
          {
            target: { tabId },
            files: ['content-script.js'],
          },
          () => {
            if (chrome.runtime.lastError) {
              console.debug(
                `[PhishGuard SW] Dynamic injection failed for tab ${tabId}: ${chrome.runtime.lastError.message}`
              );
              done(undefined);
            } else {
              console.debug(`[PhishGuard SW] Dynamic injection succeeded for tab ${tabId}, querying DOM...`);
              chrome.tabs.sendMessage(tabId, { type: 'INSPECT_PAGE_DOM' }, (r2) => {
                if (!chrome.runtime.lastError && r2 && r2.data) {
                  console.debug(`[PhishGuard SW] Post-injection query succeeded for tab ${tabId}:`, {
                    hasPassword: r2.data.hasPasswordField,
                    crossOrigin: r2.data.hasCrossOriginForm,
                    brandMismatch: !!r2.data.brandMismatch,
                    urgentPhrases: r2.data.detectedUrgentPhrases?.length,
                    hiddenIframe: r2.data.hasHiddenIframe,
                  });
                  done(r2.data);
                } else {
                  console.debug(
                    `[PhishGuard SW] Post-injection query failed for tab ${tabId}: ${chrome.runtime.lastError?.message}`
                  );
                  done(undefined);
                }
              });
            }
          }
        );
      } else {
        done(undefined);
      }
    });
  });
}

// In-flight / recent processing map to prevent duplicate scans on rapid navigation events
const recentlyProcessed = new Map<number, { url: string; timestamp: number }>();
// Tracks tabs whose pre-load scan classified as Suspicious so onCompleted can offer an inline banner
const suspiciousTabs = new Map<number, { url: string; result: ScanResult }>();

/**
 * Evaluates navigation target and redirects to warning page if high risk or malicious.
 */
async function handleNavigation(tabId: number, url: string): Promise<void> {
  if (!/^https?:\/\//i.test(url)) {
    recentlyProcessed.delete(tabId);
    suspiciousTabs.delete(tabId);
    return;
  }

  // Do not intercept warning page itself or extension pages
  const warningPageBase = chrome.runtime.getURL('warning.html');
  if (url.startsWith(warningPageBase) || url.startsWith('chrome-extension://')) return;

  // Deduplication check for same tab and URL within 3000ms
  const last = recentlyProcessed.get(tabId);
  const now = Date.now();
  if (last && last.url === url && now - last.timestamp < 3000) {
    return;
  }
  const navigation = { url, timestamp: now };
  recentlyProcessed.set(tabId, navigation);
  suspiciousTabs.delete(tabId);

  // Check temporary session bypass
  if (await isSessionBypassed(url)) return;

  try {
    const storage = await storageManager.getStorage();
    if (!storage.settings.protectionEnabled) {
      return; // Protection is toggled off
    }

    const scanResult = await orchestrator.scan(url, storage.settings);

    // Record in history if meaningful
    await storageManager.recordScan(scanResult);

    if (recentlyProcessed.get(tabId) !== navigation) return;
    if (shouldBlockNavigation(scanResult, storage.settings, false)) {
      suspiciousTabs.delete(tabId);
      blockTab(tabId, scanResult);
    } else if (scanResult.classification === 'Suspicious' && !scanResult.isAllowlisted) {
      suspiciousTabs.set(tabId, { url, result: scanResult });
    } else {
      suspiciousTabs.delete(tabId);
    }
  } catch (err) {
    console.error('[PhishGuard SW] Navigation analysis error:', err);
  }
}

/**
 * Handles incoming web navigation events.
 * Intercepts high-risk or malicious URLs and redirects to the warning interstitial.
 */
if (typeof chrome !== 'undefined' && chrome.webNavigation) {
  if (chrome.webNavigation.onBeforeNavigate) {
    chrome.webNavigation.onBeforeNavigate.addListener((details) => {
      if (details.frameId === 0) {
        handleNavigation(details.tabId, details.url);
      }
    });
  }
  if (chrome.webNavigation.onCommitted) {
    chrome.webNavigation.onCommitted.addListener((details) => {
      if (details.frameId === 0) {
        handleNavigation(details.tabId, details.url);
      }
    });
  }
  if (chrome.webNavigation.onCompleted) {
    chrome.webNavigation.onCompleted.addListener(async (details) => {
      if (details.frameId !== 0) return;
      const entry = suspiciousTabs.get(details.tabId);
      if (!entry || entry.url !== details.url) return;
      suspiciousTabs.delete(details.tabId);

      try {
        const storage = await storageManager.getStorage();
        if (
          !storage.settings.protectionEnabled ||
          storage.settings.inlineCautionBannerEnabled === false ||
          (await isSessionBypassed(details.url))
        ) {
          return;
        }
        const domSignals = await queryTabDomSignals(details.tabId);
        if (recentlyProcessed.get(details.tabId)?.url !== entry.url) return;
        const hasInsecureAuth = entry.result.findings.some(
          (f) => f.id === 'INSECURE_HTTP_CREDENTIAL_FORM'
        );
        if (domSignals?.hasPasswordField || hasInsecureAuth) {
          const topTitle = entry.result.findings[0]?.title || 'Suspicious indicators detected.';
          chrome.tabs.sendMessage(
            details.tabId,
            {
              type: 'SHOW_CAUTION_BANNER',
              payload: {
                score: entry.result.score,
                reason: topTitle,
                hostname: entry.result.hostname,
              },
            },
            () => {
              void chrome.runtime.lastError;
            }
          );
        }
      } catch {
        // Non-fatal if tab navigated away
      }
    });
  }
}

// Clean up tab tracking when tabs close
if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.onRemoved) {
  chrome.tabs.onRemoved.addListener((tabId) => {
    recentlyProcessed.delete(tabId);
    recentlyBlocked.delete(tabId);
    suspiciousTabs.delete(tabId);
  });
}

/**
 * Typed runtime message dispatcher.
 */
if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.onMessage) {
  chrome.runtime.onMessage.addListener((message: ExtensionMessage, _sender, sendResponse: (res: MessageResponse<any>) => void) => {
    (async () => {
      try {
        if (!message || typeof message.type !== 'string') {
          sendResponse({ success: false, error: 'Invalid message payload' });
          return;
        }

        switch (message.type) {
          case 'SCAN_URL': {
            const payload = message.payload as { url?: unknown; domSignals?: unknown } | undefined;
            if (!payload || !isScannableHttpUrl(payload.url)) {
              sendResponse({ success: false, error: 'Invalid scan request: a valid http(s) URL is required.' });
              break;
            }
            const storage = await storageManager.getStorage();
            const result = await orchestrator.scan(
              payload.url,
              storage.settings,
              payload.domSignals as DomSignals | undefined
            );
            await storageManager.recordScan(result);
            sendResponse({ success: true, data: result });
            break;
          }

          case 'PAGE_DOM_INSPECTED': {
            const payload = message.payload as { url?: unknown; domSignals?: unknown } | undefined;
            if (
              !payload ||
              !isScannableHttpUrl(payload.url) ||
              typeof payload.domSignals !== 'object' ||
              payload.domSignals === null
            ) {
              sendResponse({ success: false, error: 'Invalid page inspection payload.' });
              break;
            }

            const url = payload.url;
            const domSignals = payload.domSignals as DomSignals;
            const storage = await storageManager.getStorage();
            if (!storage.settings.protectionEnabled) {
              sendResponse({ success: true, data: null });
              break;
            }
            const result = await orchestrator.scan(url, storage.settings, domSignals);
            await storageManager.recordScan(result);

            // Automatic warning trigger when high threat is exposed via DOM inspection
            if (_sender.tab?.id) {
              const tabId = _sender.tab.id;
              const bypassed = await isSessionBypassed(url);
              const current = await chrome.tabs.get(tabId).catch(() => undefined);
              if (current?.url !== url || (current.pendingUrl && current.pendingUrl !== url)) {
                sendResponse({ success: true, data: null });
                break;
              }
              if (shouldBlockNavigation(result, storage.settings, bypassed)) {
                blockTab(tabId, result);
              } else if (
                storage.settings.protectionEnabled &&
                storage.settings.inlineCautionBannerEnabled !== false &&
                !bypassed &&
                !result.isAllowlisted &&
                result.classification === 'Suspicious' &&
                (domSignals.hasPasswordField ||
                  result.findings.some((f) => f.id === 'INSECURE_HTTP_CREDENTIAL_FORM'))
              ) {
                const topTitle = result.findings[0]?.title || 'Suspicious indicators detected.';
                chrome.tabs.sendMessage(
                  tabId,
                  {
                    type: 'SHOW_CAUTION_BANNER',
                    payload: {
                      score: result.score,
                      reason: topTitle,
                      hostname: result.hostname,
                    },
                  },
                  () => {
                    // Ignore missing receiver if tab navigated away
                    void chrome.runtime.lastError;
                  }
                );
              }
            }

            sendResponse({ success: true, data: result });
            break;
          }

          case 'GET_CURRENT_TAB_STATUS': {
            const resolveActiveTab = async (): Promise<chrome.tabs.Tab | undefined> => {
              return new Promise((res) => {
                chrome.tabs.query({ active: true, lastFocusedWindow: true }, (tabs) => {
                  if (!chrome.runtime.lastError && tabs && tabs.length > 0 && tabs[0].url) {
                    res(tabs[0]);
                    return;
                  }
                  chrome.tabs.query({ active: true, currentWindow: true }, (tabs2) => {
                    if (!chrome.runtime.lastError && tabs2 && tabs2.length > 0 && tabs2[0].url) {
                      res(tabs2[0]);
                      return;
                    }
                    chrome.tabs.query({ active: true }, (tabs3) => {
                      if (!chrome.runtime.lastError && tabs3 && tabs3.length > 0 && tabs3[0].url) {
                        res(tabs3[0]);
                        return;
                      }
                      res(undefined);
                    });
                  });
                });
              });
            };

            const currentTab = await resolveActiveTab();
            if (!currentTab || !currentTab.url) {
              sendResponse({
                success: true,
                data: { supported: false, reason: 'No active browser tab found.' },
              });
              break;
            }

            const tabUrl = currentTab.url;
            console.debug(`[PhishGuard SW] Active tab resolved: id=${currentTab.id}, host=${safeHostForLog(tabUrl)}`);

            if (!tabUrl.startsWith('http://') && !tabUrl.startsWith('https://')) {
              sendResponse({
                success: true,
                data: {
                  supported: false,
                  reason: `Unsupported page scheme (${tabUrl.split(':')[0] || 'internal'}). PhishGuard scans standard web pages.`,
                  url: tabUrl,
                },
              });
              break;
            }

            const storage = await storageManager.getStorage();
            let domSignals: DomSignals | undefined;

            if (currentTab.id) {
              try {
                domSignals = await queryTabDomSignals(currentTab.id);
              } catch {
                // Content script unavailable
              }
            }

            const result = await orchestrator.scan(tabUrl, storage.settings, domSignals);
            await storageManager.recordScan(result);

            console.debug(
              `[PhishGuard SW] Scan completed for ${safeHostForLog(tabUrl)}: score=${result.score}, classification=${result.classification}, findings=${result.findings.map((f) => f.id).join(', ')}`
            );

            sendResponse({
              success: true,
              data: {
                supported: true,
                scanResult: result,
                protectionEnabled: storage.settings.protectionEnabled,
              },
            });
            break;
          }

          case 'GET_SETTINGS': {
            const storage = await storageManager.getStorage();
            sendResponse({ success: true, data: storage.settings });
            break;
          }

          case 'UPDATE_SETTINGS': {
            const updates = message.payload as Record<string, unknown> | undefined;
            if (!updates || typeof updates !== 'object') {
              sendResponse({ success: false, error: 'Invalid settings payload.' });
              break;
            }
            if ('protectionEnabled' in updates && typeof updates.protectionEnabled !== 'boolean') {
              sendResponse({ success: false, error: 'protectionEnabled must be a boolean.' });
              break;
            }
            if (
              'strictnessPolicy' in updates &&
              !['permissive', 'balanced', 'strict'].includes(String(updates.strictnessPolicy))
            ) {
              sendResponse({ success: false, error: 'Invalid strictness policy.' });
              break;
            }
            if ('allowlist' in updates && !Array.isArray(updates.allowlist)) {
              sendResponse({ success: false, error: 'allowlist must be an array.' });
              break;
            }
            if ('rdapLookupEnabled' in updates && typeof updates.rdapLookupEnabled !== 'boolean') {
              sendResponse({ success: false, error: 'rdapLookupEnabled must be a boolean.' });
              break;
            }
            if (
              'inlineCautionBannerEnabled' in updates &&
              typeof updates.inlineCautionBannerEnabled !== 'boolean'
            ) {
              sendResponse({ success: false, error: 'inlineCautionBannerEnabled must be a boolean.' });
              break;
            }
            const updated = await storageManager.updateSettings(updates as Partial<UserSettings>);
            // Send only the toggle. A storage listener in every tab would receive history writes too.
            if ('protectionEnabled' in updates) {
              const tabs = await chrome.tabs.query({});
              for (const tab of tabs) {
                if (tab.id === undefined || tab.discarded) continue;
                void chrome.tabs.sendMessage(tab.id, {
                  type: 'PROTECTION_CHANGED', payload: updated.protectionEnabled,
                }).catch(() => {}); // Browser pages have no receiver.
              }
            }
            await syncDnrPolicies(updated);
            sendResponse({ success: true, data: updated });
            break;
          }

          case 'ADD_ALLOWLIST': {
            const payload = message.payload as { domain?: unknown; comment?: unknown } | undefined;
            if (!payload || typeof payload.domain !== 'string') {
              sendResponse({ success: false, error: 'A domain string is required.' });
              break;
            }
            const comment = typeof payload.comment === 'string' ? payload.comment : undefined;
            const result = await storageManager.addAllowlistEntry(payload.domain, comment);
            if (result.success) {
              const storage = await storageManager.getStorage();
              await syncDnrPolicies(storage.settings);
            }
            sendResponse(result.success ? { success: true, data: result.entry } : { success: false, error: result.error || 'Failed to add allowlist entry' });
            break;
          }

          case 'REMOVE_ALLOWLIST': {
            const payload = message.payload as { domain?: unknown } | undefined;
            if (!payload || typeof payload.domain !== 'string') {
              sendResponse({ success: false, error: 'A domain string is required.' });
              break;
            }
            const success = await storageManager.removeAllowlistEntry(payload.domain);
            if (success) {
              const storage = await storageManager.getStorage();
              await syncDnrPolicies(storage.settings);
            }
            sendResponse({ success: true, data: success });
            break;
          }

          case 'CLEAR_HISTORY': {
            const success = await storageManager.clearHistory();
            sendResponse({ success: true, data: success });
            break;
          }

          case 'RECORD_BYPASS': {
            const bypassUrl = (message.payload as { url?: unknown } | undefined)?.url;
            if (!isScannableHttpUrl(bypassUrl)) {
              sendResponse({ success: false, error: 'Invalid bypass URL.' });
              break;
            }
            await recordSessionBypass(bypassUrl);
            await addSessionDnrBypass(bypassUrl);
            sendResponse({ success: true, data: true });
            break;
          }

          case 'GET_HISTORY': {
            const storage = await storageManager.getStorage();
            sendResponse({ success: true, data: storage.history });
            break;
          }

          default:
            sendResponse({ success: false, error: 'Unknown message type' });
        }
      } catch (err: any) {
        sendResponse({ success: false, error: err.message || 'Internal error' });
      }
    })();

    return true; // Keep message channel open for async response
  });
}

