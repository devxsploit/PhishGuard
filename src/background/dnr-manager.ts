import { UserSettings } from '../types';

const STATIC_RULESET_ID = 'known_phishing_ruleset';
const ALLOWLIST_RULE_ID_BASE = 10000;
const SESSION_BYPASS_RULE_ID_BASE = 20000;

export { STATIC_RULESET_ID };

function isDnrAvailable(): boolean {
  return (
    typeof chrome !== 'undefined' &&
    Boolean(chrome.declarativeNetRequest) &&
    typeof chrome.declarativeNetRequest.updateDynamicRules === 'function'
  );
}

/**
 * Synchronizes MV3 declarativeNetRequest rules with the user's current settings:
 * - Enables/disables the static phishing ruleset based on `protectionEnabled`.
 * - Installs high-priority `allow` rules for every user-allowlisted domain so DNR
 *   never blocks a domain the user explicitly trusts.
 */
export async function syncDnrPolicies(settings: UserSettings): Promise<void> {
  if (!isDnrAvailable()) return;

  try {
    if (typeof chrome.declarativeNetRequest.updateEnabledRulesets === 'function') {
      await chrome.declarativeNetRequest.updateEnabledRulesets(
        settings.protectionEnabled
          ? { enableRulesetIds: [STATIC_RULESET_ID] }
          : { disableRulesetIds: [STATIC_RULESET_ID] }
      );
    }

    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const removeRuleIds = existing.map((r) => r.id);

    const addRules: chrome.declarativeNetRequest.Rule[] = (settings.allowlist || [])
      .map((entry) => entry.domain?.toLowerCase().trim())
      .filter((domain): domain is string => Boolean(domain && /^[a-z0-9.-]+$/.test(domain)))
      .slice(0, 500)
      .map((domain, idx) => ({
        id: ALLOWLIST_RULE_ID_BASE + idx,
        priority: 100,
        action: { type: chrome.declarativeNetRequest.RuleActionType.ALLOW },
        condition: {
          urlFilter: `||${domain}^`,
          resourceTypes: [chrome.declarativeNetRequest.ResourceType.MAIN_FRAME],
        },
      }));

    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds,
      addRules,
    });
  } catch (err) {
    console.warn('[PhishGuard DNR] Failed to sync declarativeNetRequest policies:', err);
  }
}

/**
 * Grants a session-scoped DNR `allow` rule for a specific URL path when a user clicks
 * "Proceed Anyway" on the warning page, preventing immediate DNR re-interception.
 */
export async function addSessionDnrBypass(urlStr: string): Promise<void> {
  if (
    typeof chrome === 'undefined' ||
    !chrome.declarativeNetRequest ||
    typeof chrome.declarativeNetRequest.updateSessionRules !== 'function'
  ) {
    return;
  }

  try {
    const parsed = new URL(urlStr);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return;

    const filter = `|${parsed.protocol}//${parsed.hostname}${parsed.pathname}`;
    const existingSessionRules =
      typeof chrome.declarativeNetRequest.getSessionRules === 'function'
        ? await chrome.declarativeNetRequest.getSessionRules()
        : [];
    const duplicateRuleIds = existingSessionRules
      .filter((r) => r.condition?.urlFilter === filter)
      .map((r) => r.id);
    const maxId = existingSessionRules.reduce(
      (max, r) => (r.id >= SESSION_BYPASS_RULE_ID_BASE && r.id > max ? r.id : max),
      SESSION_BYPASS_RULE_ID_BASE - 1
    );
    const ruleId = maxId + 1;

    await chrome.declarativeNetRequest.updateSessionRules({
      removeRuleIds: duplicateRuleIds,
      addRules: [
        {
          id: ruleId,
          priority: 90,
          action: { type: chrome.declarativeNetRequest.RuleActionType.ALLOW },
          condition: {
            urlFilter: filter,
            resourceTypes: [chrome.declarativeNetRequest.ResourceType.MAIN_FRAME],
          },
        },
      ],
    });
  } catch (err) {
    console.warn('[PhishGuard DNR] Failed to add session bypass rule:', err);
  }
}
