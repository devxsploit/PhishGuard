import { parse } from 'tldts';
import { AllowlistEntry, ScanResult, StorageSchema, UserSettings } from '../types';

export const CURRENT_STORAGE_VERSION = 1;

export const DEFAULT_SETTINGS: UserSettings = {
  protectionEnabled: true,
  strictnessPolicy: 'balanced',
  externalReputationEnabled: false,
  googleSafeBrowsingApiKey: '',
  rdapLookupEnabled: false,
  inlineCautionBannerEnabled: true,
  maxHistoryEntries: 50,
  allowlist: [],
};

export const DEFAULT_STORAGE: StorageSchema = {
  version: CURRENT_STORAGE_VERSION,
  settings: DEFAULT_SETTINGS,
  history: [],
  reputationCache: {},
};

/**
 * Validates a user-supplied domain for allowlisting.
 * Prevents dangerous substrings, path components, or invalid characters.
 */
export function validateAllowlistDomain(rawInput: string): { isValid: boolean; normalized: string; error?: string } {
  const trimmed = (rawInput || '').trim().toLowerCase();

  if (!trimmed) {
    return { isValid: false, normalized: '', error: 'Domain cannot be empty.' };
  }

  // Reject wildcards, schemes, paths, or query strings
  if (trimmed.includes('*') || trimmed.includes('/') || trimmed.includes('?') || trimmed.includes('#') || trimmed.includes('@')) {
    return { isValid: false, normalized: '', error: 'Enter a valid domain name without wildcards, paths, schemes, or symbols.' };
  }

  // Strip port if user typed one
  const domainOnly = trimmed.split(':')[0] || '';

  // Validate format using PSL
  const parsed = parse(domainOnly);
  if (!parsed.isIcann && !parsed.isIp && !parsed.domain) {
    return { isValid: false, normalized: '', error: 'Invalid domain structure or unknown TLD.' };
  }

  return { isValid: true, normalized: domainOnly };
}

/**
 * In-memory fallback or Chrome storage wrapper.
 */
class ExtensionStorageManager {
  private inMemoryData: StorageSchema = JSON.parse(JSON.stringify(DEFAULT_STORAGE));

  private isChromeStorageAvailable(): boolean {
    return typeof chrome !== 'undefined' && !!chrome.storage && !!chrome.storage.local;
  }

  /**
   * Initializes storage and performs migrations if necessary.
   */
  async getStorage(): Promise<StorageSchema> {
    if (!this.isChromeStorageAvailable()) {
      return this.inMemoryData;
    }

    return new Promise((resolve) => {
      chrome.storage.local.get(null, (result) => {
        if (chrome.runtime.lastError || !result || Object.keys(result).length === 0) {
          // Initialize fresh storage
          chrome.storage.local.set(DEFAULT_STORAGE, () => resolve(DEFAULT_STORAGE));
          return;
        }

        try {
          const data = result as StorageSchema;
          // Schema version check and migration hook
          if (!data.version || data.version < CURRENT_STORAGE_VERSION) {
            const migrated = this.migrate(data);
            chrome.storage.local.set(migrated, () => resolve(migrated));
            return;
          }

          // Ensure all settings fields (including newer defaults) and history are present
          data.settings = { ...DEFAULT_SETTINGS, ...(data.settings || {}) };
          if (!Array.isArray(data.history)) data.history = [];
          if (!data.reputationCache) data.reputationCache = {};

          resolve(data);
        } catch {
          // Corrupt storage recovery
          chrome.storage.local.set(DEFAULT_STORAGE, () => resolve(DEFAULT_STORAGE));
        }
      });
    });
  }

  /**
   * Safe migration pipeline for future schema updates.
   */
  public migrate(oldData: Partial<StorageSchema>): StorageSchema {
    return {
      version: CURRENT_STORAGE_VERSION,
      settings: {
        ...DEFAULT_SETTINGS,
        ...(oldData.settings || {}),
      },
      history: Array.isArray(oldData.history) ? oldData.history : [],
      reputationCache: oldData.reputationCache || {},
    };
  }

  /**
   * Updates partial user settings.
   */
  async updateSettings(updates: Partial<UserSettings>): Promise<UserSettings> {
    const storage = await this.getStorage();
    const updatedSettings: UserSettings = {
      ...storage.settings,
      ...updates,
    };

    storage.settings = updatedSettings;

    if (this.isChromeStorageAvailable()) {
      await new Promise<void>((resolve) => {
        chrome.storage.local.set({ settings: updatedSettings }, () => resolve());
      });
    } else {
      this.inMemoryData.settings = updatedSettings;
    }

    return updatedSettings;
  }

  /**
   * Adds a validated entry to the allowlist.
   */
  async addAllowlistEntry(domainInput: string, comment?: string): Promise<{ success: boolean; entry?: AllowlistEntry; error?: string }> {
    const validation = validateAllowlistDomain(domainInput);
    if (!validation.isValid) {
      return { success: false, error: validation.error };
    }

    const storage = await this.getStorage();
    const existing = storage.settings.allowlist.find((e) => e.domain === validation.normalized);
    if (existing) {
      return { success: false, error: `'${validation.normalized}' is already in your allowlist.` };
    }

    const newEntry: AllowlistEntry = {
      id: `allow_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`,
      domain: validation.normalized,
      addedAt: Date.now(),
      comment: comment?.trim() || undefined,
    };

    const newAllowlist = [...storage.settings.allowlist, newEntry];
    await this.updateSettings({ allowlist: newAllowlist });

    return { success: true, entry: newEntry };
  }

  /**
   * Removes a domain entry from the allowlist.
   */
  async removeAllowlistEntry(domainInput: string): Promise<boolean> {
    const storage = await this.getStorage();
    const target = domainInput.toLowerCase().trim();
    const newAllowlist = storage.settings.allowlist.filter((e) => e.domain !== target && e.id !== target);

    await this.updateSettings({ allowlist: newAllowlist });
    return true;
  }

  // Serialize history read/modify/write operations across simultaneous tab scans and clears.
  private historyQueue = Promise.resolve();

  private enqueueHistory(write: () => Promise<void>): Promise<void> {
    const pending = this.historyQueue.then(write);
    this.historyQueue = pending.catch(() => {});
    return pending;
  }

  /**
   * Records a completed scan into capped local history.
   */
  recordScan(scan: ScanResult): Promise<void> {
    return this.enqueueHistory(() => this.appendScan(scan));
  }

  private async appendScan(scan: ScanResult): Promise<void> {
    const storage = await this.getStorage();
    const maxEntries = storage.settings.maxHistoryEntries || 50;

    // Filter out duplicates of same host scanned within past 5 seconds
    const filtered = storage.history.filter((h) => !(h.hostname === scan.hostname && Math.abs(h.timestamp - scan.timestamp) < 5000));

    // Prepend new scan, cap at maxEntries
    const updatedHistory = [scan, ...filtered].slice(0, maxEntries);
    storage.history = updatedHistory;

    if (this.isChromeStorageAvailable()) {
      await new Promise<void>((resolve) => {
        chrome.storage.local.set({ history: updatedHistory }, () => resolve());
      });
    } else {
      this.inMemoryData.history = updatedHistory;
    }
  }

  /**
   * Clears the scan history.
   */
  async clearHistory(): Promise<boolean> {
    await this.enqueueHistory(async () => {
      if (this.isChromeStorageAvailable()) {
        await chrome.storage.local.set({ history: [] });
      } else {
        this.inMemoryData.history = [];
      }
    });
    return true;
  }
}

export const storageManager = new ExtensionStorageManager();
