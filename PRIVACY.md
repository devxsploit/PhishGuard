# PhishGuard — Privacy Policy & Commitments

## 1. Local-First Philosophy
PhishGuard is built from the ground up to protect user privacy. All core security features—including URL normalization, domain analysis, Punycode decoding, lookalike brand detection, Bloom-filter threat matching, MV3 `declarativeNetRequest` static rules, on-device ML classification, and heuristic scoring—operate 100% locally inside the extension.

## 2. No Accounts & No Telemetry
- **No User Accounts**: PhishGuard does not require an account, sign-in, email, or subscription.
- **Zero Telemetry**: There is no analytics tracking, error reporting ping, or tracking beacon.
- **No Data Monetization**: Browsing habits and URLs are never sold, monetized, or aggregated.

## 3. Data Storage & Retention
- **Local Storage Only**: All settings, allowlists, and scan histories are stored exclusively in Chrome's sandboxed `chrome.storage.local`.
- **Query Redaction**: Before storing scan records or displaying URLs, query parameters that carry tokens, authentication credentials, or passwords (e.g. `token`, `auth`, `key`, `apiKey`, `password`, `session`) are redacted with `[REDACTED]`.
- **User Control**: You can clear your entire scan history at any time with a single click in the Popup or Settings page.

## 4. Optional External Intelligence
By default, zero external network requests are made by PhishGuard. External checks only run if you explicitly opt in from Settings:
- **Google Safe Browsing v4 (Optional)**: If enabled with your own API key, PhishGuard sends only `scheme://host[:port]/path` (query strings and fragments are stripped before transmission).
- **RDAP Domain Registration Age (Optional)**: If enabled, PhishGuard queries `https://rdap.org/domain/<registrableDomain>` using **only** the registrable domain (never paths, query parameters, or fragments) and skips local, reserved, and curated known-safe domains.
