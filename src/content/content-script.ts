import { showInlineCautionBanner } from './caution-banner';
import { inspectDom } from './dom-inspector';
import { DomSignals, ExtensionMessage } from '../types';

const loadedMarker = window as Window & { __phishguardContentScriptLoaded?: boolean };

/**
 * Signals that justify an unprompted scan of the page. An ordinary login form is
 * deliberately not enough to trigger one.
 */
function hasProactiveSignals(signals: DomSignals): boolean {
  return Boolean(
    signals.brandMismatch ||
      (signals.hasCrossOriginForm && signals.hasPasswordField) ||
      signals.detectedUrgentPhrases.length >= 2
  );
}

/**
 * Compact identity of the deception-relevant signals. Repeated mutations that leave the
 * signals unchanged (streaming text, timers, animations) must not trigger new scans.
 */
function signalFingerprint(signals: DomSignals): string {
  return JSON.stringify([
    signals.hasPasswordField,
    signals.passwordFieldCount,
    signals.crossOriginFormAction || '',
    signals.claimedBrand || '',
    signals.brandMismatch?.claimedBrand || '',
    signals.detectedUrgentPhrases,
    signals.hasHiddenIframe,
    signals.hiddenIframeSrc || '',
  ]);
}

function start(): void {
  let debounceTimer: ReturnType<typeof setTimeout> | null = null;
  let lastSentFingerprint = '';
  let lastSentUrl = '';

  function performInspection(): DomSignals {
    return inspectDom(document, window.location.href);
  }

  function reportIfChanged(signals: DomSignals): void {
    if (!hasProactiveSignals(signals)) return;

    const url = window.location.href;
    const fingerprint = signalFingerprint(signals);
    if (fingerprint === lastSentFingerprint && url === lastSentUrl) return;

    lastSentFingerprint = fingerprint;
    lastSentUrl = url;

    try {
      if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
        // Hostname only: never log or transmit page text or full query strings.
        console.debug('[PhishGuard CS] Reporting deception signals for', window.location.hostname);
        chrome.runtime
          .sendMessage({
            type: 'PAGE_DOM_INSPECTED',
            payload: { url, domSignals: signals },
          })
          .catch(() => {
            // Worker asleep or extension reloaded; the next navigation re-evaluates.
          });
      }
    } catch {
      // Ignore runtime messaging errors if the extension context was invalidated.
    }
  }

  // Initial inspection of the current document.
  reportIfChanged(performInspection());

  // Respond to explicit scan requests from the popup or background worker.
  if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener((msg: ExtensionMessage, _sender, sendResponse) => {
      if (msg && msg.type === 'INSPECT_PAGE_DOM') {
        const freshSignals = performInspection();
        sendResponse({ success: true, data: freshSignals });
        return false; // Synchronous response delivered
      }
      if (msg && msg.type === 'SHOW_CAUTION_BANNER' && msg.payload) {
        showInlineCautionBanner(msg.payload);
        sendResponse({ success: true, data: true });
        return false;
      }
    });
  }

  // Watch for dynamic Single Page Application (SPA) DOM additions and scenario switching.
  const observer = new MutationObserver(() => {
    if (debounceTimer) clearTimeout(debounceTimer);
    debounceTimer = setTimeout(() => {
      const signals = performInspection();
      reportIfChanged(signals);
    }, 400);
  });

  if (document.body) {
    observer.observe(document.body, { childList: true, subtree: true });
  } else {
    document.addEventListener('DOMContentLoaded', () => {
      if (document.body) {
        observer.observe(document.body, { childList: true, subtree: true });
      }
    });
  }
}

// The service worker injects this bundle programmatically when a tab has no receiver.
// Without this guard, every injection would add another observer and message listener,
// producing duplicate scans, duplicate history entries, and duplicate redirects.
if (!loadedMarker.__phishguardContentScriptLoaded) {
  loadedMarker.__phishguardContentScriptLoaded = true;
  start();
}
