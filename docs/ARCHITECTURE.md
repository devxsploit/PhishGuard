# PhishGuard — Architecture & System Design

## 1. Overview
PhishGuard is a Chrome Extension built under Manifest V3 adhering to strict privacy, deterministic heuristic evaluation, and modular security standards. The system runs entirely inside the client browser without mandatory backend servers or account registration.

## 2. Component Structure

```
PhishGuard/
├── public/
│   ├── manifest.json            # Manifest V3 specification
│   ├── rules/
│   │   └── known-threats.json   # MV3 declarativeNetRequest static ruleset
│   └── icons/                   # Extension icons (16, 32, 48, 128)
├── src/
│   ├── background/
│   │   ├── dnr-manager.ts       # MV3 DNR allowlist & session bypass sync
│   │   ├── navigation-policy.ts # Centralized blocking threshold policy
│   │   ├── service-worker.ts    # Navigation monitoring & message bus
│   │   └── warning-payload.ts   # Bounded interstitial serializer
│   ├── content/
│   │   ├── caution-banner.ts    # Shadow-DOM inline caution toast
│   │   ├── content-script.ts    # Page inspection & mutation observer
│   │   └── dom-inspector.ts     # Credential, brand-mismatch, & iframe checks
│   ├── engine/
│   │   ├── url-normalizer.ts    # Scheme validation, IDN, userinfo, query redaction
│   │   ├── domain-analyzer.ts   # PSL integration, subdomain depth, high-risk TLDs
│   │   ├── known-safe-domains.ts# Curated safe domains & dictionary collision guards
│   │   ├── punycode.ts          # RFC 3492 compliant punycode decoder
│   │   ├── lookalike-detector.ts# Levenshtein distance, homoglyphs, brand protection
│   │   ├── heuristic-engine.ts  # Deterministic rule evaluation
│   │   ├── ml-classifier.ts     # 14-feature on-device logistic regression classifier
│   │   ├── risk-scorer.ts       # Bounded 0-100 scoring & honest classification
│   │   ├── rule-metadata.ts     # Category, confidence, and rule limitations
│   │   ├── scan-orchestrator.ts # Coordinates rules, local DB, ML & optional providers
│   │   └── reputation/
│   │       ├── bloom-filter.ts  # O(1) Bloom filter + SHA-256 prefix utilities
│   │       ├── provider-interface.ts
│   │       ├── local-provider.ts
│   │       ├── rdap-provider.ts # Opt-in RDAP domain registration age check
│   │       └── safe-browsing-provider.ts
│   ├── storage/
│   │   └── index.ts             # Schema versioning, migrations, allowlist validation
│   ├── types/
│   │   └── index.ts             # TypeScript interfaces & message contracts
│   ├── ui/
│   │   ├── theme.css            # Minimal dark theme & accessible focus rings
│   │   └── components/
│   │       ├── Header.tsx
│   │       ├── RiskScoreCard.tsx
│   │       ├── FindingsList.tsx
│   │       └── HistoryDrawer.tsx
│   ├── popup/                   # Extension popup interface
│   ├── settings/                # Settings & Allowlist manager
│   └── warning/                 # Blocking security interstitial
└── scripts/
    └── generate-icons.js        # Icon asset generator
```

## 3. Data Flow

1. **Navigation Event**:
   - `chrome.webNavigation.onBeforeNavigate` intercepts top-frame navigation.
   - Evaluates whether protection is enabled and checks if the URL has an active session bypass.
   - Invokes `ScanOrchestrator.scan(url)`.

2. **Detection Pipeline**:
   - **Normalization**: Cleans trailing dots, standardizes ports, redacts sensitive query keys (`token`, `auth`, `password`), identifies IPv4/IPv6, and decodes Punycode.
   - **Allowlist Match**: If the registrable domain or hostname matches the user's allowlist, the scan immediately returns `Safe` (Score 0) with high confidence.
   - **Heuristic Evaluation**: Runs deterministic syntactic checks for raw IPs, `@` userinfo tricks, excessive subdomain depth, sensitive words in subdomains, and high-risk TLDs.
   - **Lookalike & Homoglyph Engine**: Compares registrable domains to protected brands using normalized Unicode confusables and Levenshtein edit distance.
   - **Local Threat Intelligence**: Checks against versioned local threat dataset.
   - **Optional Safe Browsing**: If enabled and configured, performs bounded lookup.
   - **Scoring & Classification**: Bounded scoring (0–100), rule deduplication, strictness multiplier, and honest confidence rating.

3. **Interception**:
   - If `classification === 'Malicious'` or strict threshold is breached, the navigation is redirected to `warning.html` with explicit diagnostic parameters.
   - If the user explicitly opts to proceed on `warning.html`, a session bypass token is recorded to prevent redirect loops.
