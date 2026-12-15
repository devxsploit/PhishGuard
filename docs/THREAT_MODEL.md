# PhishGuard — Threat Model & Security Boundaries

## 1. Protected Assets
- User web credentials, session tokens, and passwords.
- Protection against accidental navigation to known phishing kits, lookalike domains, and credential-harvesting pages.
- Local user browsing privacy (URLs, DOM inspection signals, and scan history remain on the device by default).

## 2. Threat Classification & In-Scope Attack Vectors

| Attack Vector | Detection Mechanism | Severity |
| :--- | :--- | :--- |
| **Known Threat List Matches** | MV3 `declarativeNetRequest` static ruleset + Bloom filter & exact local threat database (`v2026.12.1`) | Critical |
| **Punycode & Homoglyph Attacks** (e.g. `pаypal.com` with Cyrillic 'а') | RFC 3492 Punycode decoder + Unicode confusable normalization | Critical |
| **Brand Impersonation in Page Content** | Local DOM title/heading claim vs registrable domain check paired with credential lures | High |
| **Cross-Origin Credential Submission** | Context-aware form action analyzer (exempting verified orgs & recognized SSO IdPs) | High |
| **Brand in Subdomain Trickery** (e.g. `paypal.com.account-update.evil.com`) | Subdomain token analysis against registrable domain owner | High |
| **Hyphenated Brand Squatting** (e.g. `paypal-security-login.com`) | Hyphen-token combination heuristics with security-lure corroboration | High |
| **Userinfo Deception (@ trick)** (e.g. `https://paypal.com@evil.org`) | RFC 3986 credentials extraction | High |
| **Unencrypted Password Input / HTTP Auth** | Plain HTTP + credential-field / auth-path checks (exempting loopback & private LAN hosts) | Medium / High |
| **Open Redirect Parameter Masking** (e.g. `?url=https://external`) | Query redirection parameter parser ignoring same-org & recognized SSO redirects | Medium |
| **Unusual Non-Standard Port** (e.g. `:8888`, `:7000`) | Port inspection against standard web services (exempting loopback & LAN hosts) | Medium |
| **Raw IP Web Destinations** (e.g. `http://185.220.101.5/login`) | IPv4 and IPv6 literal detection with private/documentation IP differentiation | Low / Medium |
| **Excessive Subdomain Camouflage** (e.g. `a.b.c.d.suspicious.com`) | Subdomain depth analysis (suppressed on curated known-safe domains) | Low / Medium |
| **On-Device ML Multi-Signal Corroboration** | 14-feature local logistic regression classifier (`ml-classifier.ts`) | Low (Corroborating) |
| **Opt-In Domain Age & Safe Browsing** | Optional RDAP domain registration age (`< 30d`) & Google Safe Browsing v4 lookups | Medium / Critical |

## 3. Out-of-Scope Threats & Known Limitations
- **Zero-Day File Exploits**: Drive-by browser zero-days or malware executables downloaded post-navigation are out of scope for URL and DOM inspection heuristics.
- **Compromised Legitimate Platforms**: If an authentic high-reputation domain (e.g., a legitimate file-sharing or SaaS domain) hosts an uncataloged phishing document without deceptive DOM signals, local URL heuristics alone cannot flag it without a reputation-feed match.
- **Post-Load Script Execution for DOM-Only Findings**: Navigation-time URL checks and DNR rules block known or URL-evident threats before load; DOM-derived findings are evaluated at `document_idle` and trigger a tab redirect or inline caution banner afterward.

## 4. Privacy & False-Positive Protections
- **Zero Telemetry**: No remote analytics, tracking pixels, or diagnostic pingbacks.
- **Query & Fragment Redaction**: Credential-like query parameters and OAuth fragment tokens are sanitized in memory before persistence or optional lookups.
- **Known-Safe & Dictionary Collision Safeguards**: Curated authentic domains and ordinary English words (`email.com`, `apply.com`, `phase.com`, etc.) are protected from noisy lexical/typosquatting false alarms.
- **Strictly Scoped Allowlists**: Disallows wildcard expressions (`*.evil.com`) or sub-path bypasses and syncs allowlist entries to high-priority DNR `allow` rules.
