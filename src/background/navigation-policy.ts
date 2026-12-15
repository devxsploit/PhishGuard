import { ScanResult, UserSettings } from '../types';

/**
 * Single source of truth for the navigation blocking decision. The service worker and
 * the regression tests both use this function so thresholds cannot silently drift.
 */
export function shouldBlockNavigation(
  scanResult: ScanResult,
  settings: UserSettings,
  isSessionBypassed: boolean
): boolean {
  if (!settings.protectionEnabled) return false;
  if (isSessionBypassed) return false;
  if (scanResult.isAllowlisted) return false;

  return (
    scanResult.classification === 'Malicious' ||
    (settings.strictnessPolicy === 'strict' && scanResult.score >= 35)
  );
}
