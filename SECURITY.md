# PhishGuard — Security Policy

## 1. Reporting Security Vulnerabilities
If you discover a security vulnerability in PhishGuard (such as a bypass technique, parser vulnerability, or memory issue), please report it responsibly:
- Email: `security@phishguard.local` or open a private vulnerability report on the repository.
- Include a minimal reproducible test URL and description of the behavior.

## 2. Manifest V3 Security Posture
PhishGuard is designed to comply with Google Chrome's Manifest V3 security requirements:
- **No Remote Code Execution**: All application scripts and engines are bundled locally into `dist/`. No `eval()`, `new Function()`, or dynamic `<script>` injections are used.
- **Strict Content Security Policy**:
  ```json
  "content_security_policy": {
    "extension_pages": "script-src 'self'; object-src 'self'"
  }
  ```
- **Principle of Least Privilege**:
  - `storage`: For storing local configuration, allowlist, and capped history.
  - `alarms`: For periodic cache eviction.
  - `tabs`: For reading current tab URL to enable the popup scanner.
  - `webNavigation`: For intercepting top-frame navigations before dangerous phishing pages load.
  - No `<all_urls>` host permissions requested by default. Optional host permission for Google Safe Browsing is requested only when explicitly enabled by the user.

## 3. Threat Model Limitations
While PhishGuard catches a vast range of synthetic, homoglyph, and lookalike attacks, no URL-based heuristic tool can guarantee 100% protection against zero-day phishing kits or compromised authentic cloud storage. Always inspect the browser address bar before entering high-value credentials.
