# PhishGuard

[![Manifest V3](https://img.shields.io/badge/Manifest-V3-emerald.svg)](https://developer.chrome.com/docs/extensions/mv3/intro/)
[![TypeScript](https://img.shields.io/badge/TypeScript-Strict-blue.svg)](https://www.typescriptlang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-gray.svg)](LICENSE)

A privacy-first **Manifest V3** browser extension for Chrome and Brave that detects and blocks phishing and deceptive websites in real time — running locally in your browser by default.

## What It Does
PhishGuard protects your credentials by analyzing websites before and as they load. When a site shows strong phishing signals (fake login pages, lookalike domains, hidden credential exfiltration, or known malicious hosts), PhishGuard blocks it before you enter passwords or payment details.

## How It Works
PhishGuard uses a 4-layer defense pipeline:

1. **Network-Level Blocking (`declarativeNetRequest`)**  
   Blocks known malicious domains before a request leaves the browser, while honoring your trusted allowlist with high-priority allow rules.
2. **Pre-Load URL & Lookalike Analysis (`webNavigation`)**  
   Inspects URLs on navigation using a Bloom-filter local threat list, RFC 3492 Punycode decoding, Unicode homoglyph detection (e.g., Cyrillic `а` in `pаypal.com`), brand-in-subdomain checks, and structural heuristics — paired with known-safe domain and dictionary-word safeguards to avoid false positives on real websites.
3. **On-Page Inspection & On-Device ML**  
   Inspects page forms locally for brand impersonation, cross-origin password harvesting, coercive phishing text, and covert iframes, corroborated by a 14-feature on-device logistic regression classifier. High-risk sites (`50+`) are redirected to a clean blocking page; moderately suspicious login pages (`25–49`) show a subtle dismissible caution banner.
4. **Optional Opt-In Cloud Checks (Off by Default)**  
   - **RDAP Domain Age Check:** Queries only the root domain via `rdap.org` to flag domains registered under 30 days ago.  
   - **Google Safe Browsing v4:** Optional lookup using your personal API key with query strings and tokens stripped.

## Key Benefits
- **100% Local by Default:** Zero accounts, zero telemetry, and no browsing history uploaded.
- **Built to Avoid False Positives:** Curated safe-domain lists, OAuth/SSO awareness, private LAN exemptions, and common-word collision guards keep legitimate websites working smoothly.
- **Transparent & Configurable:** Shows clear risk scores (`0–100`), exact evidence for every flag, sensitivity presets (`Permissive` / `Balanced` / `Strict`), and a domain allowlist.
- **Minimal Dark UI:** Clean popup dashboard, settings page, and blocking interstitial without visual clutter.

## How to Add It to Brave or Chrome

### 1. Build the Extension
```bash
git clone https://github.com/devxsploit/PhishGuard.git
cd PhishGuard
npm ci
npm run build
```
This generates the ready-to-load extension inside the `dist/` folder.

### 2. Load in Browser
1. Open **Brave** (`brave://extensions/`) or **Chrome** (`chrome://extensions/`).
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** (top-left).
4. Select the **`dist`** folder inside `PhishGuard`.
5. Pin **PhishGuard** from the Extensions toolbar icon for quick access.

## Run the tests

Run `npm test` to type-check and build the extension, test concurrent history updates, and run the content script on a synthetic page. The browser test uses an installed copy of Edge on Windows or Chrome elsewhere. Set `BROWSER_CHANNEL` to `chrome` or `msedge` to override the default.

The test prints sampled JavaScript heap growth for comparison between runs. It does not measure total tab memory. After rebuilding, reload the unpacked extension and refresh existing tabs before testing manually.

## Documentation
- [Architecture](docs/ARCHITECTURE.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Privacy Commitments](PRIVACY.md)
- [Security Policy](SECURITY.md)

## License
Distributed under the MIT License. See [LICENSE](LICENSE) for details.
