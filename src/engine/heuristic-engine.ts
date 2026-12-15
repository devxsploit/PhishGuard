import { parse } from 'tldts';
import { DomSignals, Finding, FindingSeverity, NormalizedUrl } from '../types';
import { analyzeDomain, isLoopbackHostname } from './domain-analyzer';
import { isKnownSafeDomain, isPrivateNetworkHostname } from './known-safe-domains';
import { detectLookalike, findBrandByRegistrableDomain, PROTECTED_BRANDS } from './lookalike-detector';

// Popular URL shorteners that mask the final destination
const KNOWN_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'is.gd',
  'buff.ly',
  'ow.ly',
  'rebrand.ly',
  'cutt.ly',
  'shorturl.at',
]);

const STANDARD_WEB_PORTS = new Set(['80', '443', '8080', '8443', '3000', '5173']);

const REDIRECT_PARAM_KEYS = new Set([
  'url',
  'redirect',
  'redirect_url',
  'redirect_uri',
  'next',
  'dest',
  'destination',
  'target',
  'r',
  'link',
  'u',
  'to',
  'forward',
  'return_to',
  'continue',
  'out',
  'view',
]);

const AUTH_KEYWORDS = [
  'login',
  'signin',
  'auth',
  'password',
  'account',
  'banking',
  'verify',
  'verification',
  'security',
  'wallet',
  'admin',
  'portal',
];

/**
 * Well-known federated identity / SSO endpoints. A form that posts a password to
 * one of these hosts is handing credentials to the identity provider itself, which
 * cannot be harvested by the embedding page. This is a property of the destination,
 * not a blanket trust exemption for the page being scanned.
 */
const RECOGNIZED_IDENTITY_PROVIDERS = [
  'accounts.google.com',
  'login.microsoftonline.com',
  'login.live.com',
  'login.microsoft.com',
  'okta.com',
  'oktapreview.com',
  'auth0.com',
  'onelogin.com',
  'duosecurity.com',
  'pingone.com',
  'pingidentity.com',
  'amazoncognito.com',
];

export type CrossOriginFormContext =
  | 'same_organization'
  | 'recognized_identity_provider'
  | 'credential_submission'
  | 'external_non_credential'
  | 'unparseable';

export interface CrossOriginFormAssessment {
  context: CrossOriginFormContext;
  severity: FindingSeverity;
  scoreContribution: number;
  title: string;
  explanation: string;
}

function isRecognizedIdentityProvider(host: string): boolean {
  const lower = host.toLowerCase();
  return RECOGNIZED_IDENTITY_PROVIDERS.some((domain) => lower === domain || lower.endsWith('.' + domain));
}

/**
 * Two registrable domains belong to the same verified organization when the curated
 * brand table lists both as authentic domains (e.g. netacad.com and cisco.com).
 */
function isSameVerifiedOrganization(pageRegDomain: string, actionRegDomain: string): boolean {
  if (!pageRegDomain || !actionRegDomain) return false;
  if (pageRegDomain === actionRegDomain) return true;
  return PROTECTED_BRANDS.some((brand) => {
    const authenticDomains = [brand.primaryDomain, ...(brand.aliases || [])].map((d) => d.toLowerCase());
    return authenticDomains.includes(pageRegDomain) && authenticDomains.includes(actionRegDomain);
  });
}

/**
 * Evaluates an external form destination in context instead of treating every
 * cross-origin action as credential theft.
 */
export function classifyCrossOriginFormAction(
  actionUrl: string,
  pageRegDomain: string,
  collectsCredentials: boolean,
  hasCorroboratingEvidence = false
): CrossOriginFormAssessment {
  let actionHost = '';
  let actionRegDomain = '';
  try {
    const parsed = new URL(actionUrl);
    actionHost = parsed.hostname.toLowerCase();
    const tld = parse(actionHost);
    actionRegDomain = (tld.domain || actionHost).toLowerCase();
  } catch {
    return hasCorroboratingEvidence
      ? {
          context: 'unparseable',
          severity: 'low',
          scoreContribution: 10,
          title: 'Unparseable Form Destination',
          explanation:
            'A form on this page targets a destination that could not be parsed. That is unusual and adds supporting context to the other indicators on this page.',
        }
      : {
          context: 'unparseable',
          severity: 'info',
          scoreContribution: 0,
          title: 'Unparseable Form Destination',
          explanation:
            'A form on this page targets a destination that could not be parsed. This is common for script-generated and about: actions, so it is not treated as evidence on its own.',
        };
  }

  if (isSameVerifiedOrganization(pageRegDomain, actionRegDomain)) {
    return {
      context: 'same_organization',
      severity: 'info',
      scoreContribution: 0,
      title: 'Cross-Domain Form Within Verified Organization',
      explanation: `The form submits to '${actionRegDomain}', which the curated brand table identifies as an authentic domain of the same organization as this page. Cross-domain submission inside one verified organization is not treated as exfiltration.`,
    };
  }

  if (isRecognizedIdentityProvider(actionHost)) {
    return {
      context: 'recognized_identity_provider',
      severity: 'info',
      scoreContribution: 0,
      title: 'Form Posts to a Recognized Identity Provider',
      explanation: `The form submits to '${actionHost}', a well-known federated identity provider. Credentials sent to the identity provider itself are not readable by this page, so this is a normal single sign-on flow rather than a credential-collection signal.`,
    };
  }

  if (collectsCredentials) {
    return {
      context: 'credential_submission',
      severity: 'high',
      scoreContribution: 40,
      title: 'Cross-Origin Form Target',
      explanation:
        'The page collects a password and submits it to an external origin completely different from the current website. In credential harvesting attacks, fake login forms commonly post directly to an external collector server.',
    };
  }

  // No password is collected: an external endpoint is routine for search, newsletter,
  // registration, support-widget and payment forms. It only adds weight when other
  // independent evidence already points at deception.
  return hasCorroboratingEvidence
    ? {
        context: 'external_non_credential',
        severity: 'low',
        scoreContribution: 15,
        title: 'External Form Target Without Credential Fields',
        explanation: `The form submits to '${actionRegDomain}', an external origin, and the page displays other deceptive indicators. Third-party form endpoints are common on legitimate sites, so this is treated as supporting context rather than proof.`,
      }
    : {
        context: 'external_non_credential',
        severity: 'info',
        scoreContribution: 0,
        title: 'External Form Target Without Credential Fields',
        explanation: `The form submits to '${actionRegDomain}', an external origin, but the page collects no password. Search, newsletter, registration and support-widget forms routinely post cross-origin, so this is not evidence of phishing on its own.`,
      };
}

export function detectSuspiciousRedirectParam(norm: NormalizedUrl): { hasRedirect: boolean; paramKey?: string; targetHost?: string } {
  if (!norm.search || norm.search.length <= 1) return { hasRedirect: false };
  const sourceRegDomain = (norm.registrableDomain || norm.hostname || '').toLowerCase();
  try {
    const params = new URLSearchParams(norm.search);
    for (const [key, val] of Array.from(params.entries())) {
      if (REDIRECT_PARAM_KEYS.has(key.toLowerCase())) {
        const decoded = decodeURIComponent(val).trim();
        if (/^(https?:|\/\/)/i.test(decoded)) {
          try {
            const target = new URL(decoded.startsWith('//') ? 'https:' + decoded : decoded);
            const targetHost = target.hostname.toLowerCase();
            if (!targetHost) continue;

            const targetParsed = parse(targetHost);
            const targetRegDomain = (targetParsed.domain || targetHost).toLowerCase();

            // Same hostname, same registrable domain (e.g. accounts.google.com -> mail.google.com),
            // same verified organization (e.g. netacad.com -> cisco.com), or recognized SSO IdP
            // are legitimate navigation flows rather than open-redirect abuse.
            if (
              targetHost === norm.hostname.toLowerCase() ||
              (sourceRegDomain && targetRegDomain === sourceRegDomain) ||
              isSameVerifiedOrganization(sourceRegDomain, targetRegDomain) ||
              isRecognizedIdentityProvider(targetHost)
            ) {
              continue;
            }

            return { hasRedirect: true, paramKey: key, targetHost: target.hostname };
          } catch {
            return { hasRedirect: true, paramKey: key, targetHost: decoded.slice(0, 40) };
          }
        }
      }
    }
  } catch {
    // Malformed search string
  }
  return { hasRedirect: false };
}

export function detectInsecureHttpAuth(norm: NormalizedUrl): boolean {
  if (norm.protocol !== 'http:') return false;
  const pathAndSearch = (norm.pathname + norm.search).toLowerCase();
  const sub = norm.subdomain.toLowerCase();

  for (const kw of AUTH_KEYWORDS) {
    const regex = new RegExp(`(^|[-._\\/=?&])${kw}([-._\\/=?&]|$)`, 'i');
    if (regex.test(pathAndSearch) || regex.test(sub)) {
      return true;
    }
  }
  return false;
}

/**
 * Runs deterministic heuristic checks against a normalized URL and optional DOM inspection signals.
 * Generates an array of findings with explicit evidence, rule IDs, and score contributions.
 */
export function evaluateHeuristics(norm: NormalizedUrl, domSignals?: DomSignals): Finding[] {
  const findings: Finding[] = [];

  if (!norm.isSupported) {
    return findings;
  }

  // Domain structural analysis
  const dom = analyzeDomain(norm);
  const isKnownSafe = isKnownSafeDomain(norm.registrableDomain);
  const isPrivateNet = isLoopbackHostname(norm.hostname) || isPrivateNetworkHostname(norm.hostname);

  // 1. Reserved documentation IP or domain (RFC 5737 / RFC 3849 / RFC 2606)
  if (dom.isDocumentationOrReservedIp || dom.isReservedDocumentationDomain) {
    findings.push({
      id: 'RESERVED_DOC_DESTINATION',
      severity: 'info',
      title: 'Reserved Documentation or Testing Destination',
      explanation:
        'This destination uses an RFC-reserved documentation IP address or testing domain (.test, .example, .invalid, .localhost). It cannot resolve to public internet infrastructure.',
      evidence: `Hostname: '${norm.hostname}'`,
      scoreContribution: 0,
      source: 'local_heuristic',
    });
  }

  // 2. Credentials in URL (RFC 3986 userinfo confusion trick: e.g. https://paypal.com@evil.org)
  if (norm.hasCredentials) {
    findings.push({
      id: 'CREDENTIALS_IN_URL',
      severity: 'high',
      title: 'Misleading Credentials in URL (@ trick)',
      explanation:
        'The URL contains username/password credentials before an "@" symbol. Attackers frequently use this technique to deceive users into believing the destination is a trusted brand appearing before the "@".',
      evidence: `URL contains userinfo credentials pointing to host '${norm.hostname}'.`,
      scoreContribution: 45,
      source: 'local_heuristic',
    });
  }

  // 3. Raw IP address as host
  if (norm.isIp && !dom.isDocumentationOrReservedIp) {
    const isPrivate = dom.isPrivateOrLocalIp;
    findings.push({
      id: 'RAW_IP_DESTINATION',
      severity: isPrivate ? 'low' : 'medium',
      title: isPrivate ? 'Local IP Address Host' : 'Raw IP Address as Destination',
      explanation: isPrivate
        ? 'The destination points to a private or local network address.'
        : 'Legitimate public services almost universally use registered domain names. Direct IP addresses are commonly seen in ad-hoc phishing hosts, malware command servers, and rapid-flux infrastructure.',
      evidence: `Destination host is an explicit IPv${norm.ipVersion} address: ${norm.hostname}`,
      scoreContribution: isPrivate ? 10 : 35,
      source: 'local_heuristic',
    });
  }

  // 3. Excessive Subdomain Depth (suppressed on curated known-safe domains such as multi-region cloud consoles)
  if (!isKnownSafe && dom.subdomainDepth >= 4) {
    findings.push({
      id: 'EXCESSIVE_SUBDOMAINS',
      severity: 'medium',
      title: 'Excessive Subdomain Depth',
      explanation:
        'This URL features 4 or more subdomain tiers. Multi-tier subdomains are frequently used by phishing kits to camouflage the real root domain.',
      evidence: `Subdomain contains ${dom.subdomainDepth} levels: '${dom.subdomainLabels.join('.')}'`,
      scoreContribution: 25,
      source: 'local_heuristic',
    });
  } else if (!isKnownSafe && dom.subdomainDepth === 3) {
    findings.push({
      id: 'DEEP_SUBDOMAINS',
      severity: 'low',
      title: 'Deep Subdomain Hierarchy',
      explanation: 'The hostname includes 3 subdomain levels, which warrants extra caution.',
      evidence: `Subdomain levels: '${dom.subdomainLabels.join('.')}'`,
      scoreContribution: 10,
      source: 'local_heuristic',
    });
  }

  // 4. Sensitive Keywords in Subdomains of unrelated domains.
  // Established brands legitimately build their own infrastructure on such subdomains
  // ('account.microsoft.com', 'support.apple.com', 'login.netacad.com'), so the keyword
  // is only suspicious when the parent domain is neither a curated brand nor known-safe.
  const parentBrand = findBrandByRegistrableDomain(norm.registrableDomain);
  if (dom.hasSuspiciousKeywordsInSubdomain && !parentBrand && !isKnownSafe) {
    findings.push({
      id: 'SENSITIVE_KEYWORD_IN_SUBDOMAIN',
      severity: 'low',
      title: 'Security or Account Keywords in Subdomain',
      explanation:
        'Sensitive account terms (e.g. login, verify, secure) were found inside the subdomain of a domain not known to belong to that brand. Phishing pages frequently embed these words in subdomains to trick users glancing at the address bar.',
      evidence: `Detected keywords: [${dom.detectedKeywords.join(', ')}] in '${norm.subdomain}' of unrelated domain '${norm.registrableDomain}'`,
      scoreContribution: 10,
      source: 'local_heuristic',
    });
  }

  // 5. High-Risk or Disproportionately Abused TLD
  if (dom.isHighRiskTld && !isKnownSafe) {
    findings.push({
      id: 'HIGH_RISK_TLD',
      severity: 'low',
      title: 'High-Abuse Top-Level Domain (TLD)',
      explanation:
        'The domain uses a TLD with statistically elevated rates of abuse, spam, or phishing campaigns according to threat intelligence datasets.',
      evidence: `Public suffix is '.${norm.publicSuffix}'`,
      scoreContribution: 15,
      source: 'local_heuristic',
    });
  }

  // 6. Punycode Hostname (context only; homoglyph impersonation is scored separately)
  if (norm.isPunycode) {
    findings.push({
      id: 'PUNYCODE_ENCODED_HOST',
      severity: 'info',
      title: 'Internationalized Punycode Domain',
      explanation:
        'The domain name uses punycode encoding (xn--). Internationalized domains are legitimate; this observation is shown for context and is only meaningful when the decoded characters imitate a brand.',
      evidence: `Encoded hostname: '${norm.hostname}' -> '${norm.unicodeHostname}'`,
      scoreContribution: 0,
      source: 'local_heuristic',
    });
  }

  // 7. Lookalike & Brand Impersonation
  const lookalike = detectLookalike(norm, PROTECTED_BRANDS);
  if (lookalike) {
    if (lookalike.matchedType === 'homoglyph') {
      findings.push({
        id: 'LOOKALIKE_HOMOGLYPH',
        severity: 'critical',
        title: `Homoglyph Impersonation of ${lookalike.brandName}`,
        explanation:
          'The domain replaces characters with identical-looking Unicode or visual confusables to masquerade as a well-known brand.',
        evidence: lookalike.evidence,
        scoreContribution: 60,
        source: 'local_heuristic',
      });
    } else if (lookalike.matchedType === 'brand_in_subdomain') {
      const isStrong = lookalike.confidence === 'high';
      findings.push({
        id: 'LOOKALIKE_BRAND_IN_SUBDOMAIN',
        severity: isStrong ? 'high' : 'low',
        title: isStrong
          ? `Brand Deception in Subdomain (${lookalike.brandName})`
          : `Brand Word in Subdomain (${lookalike.brandName})`,
        explanation: isStrong
          ? 'A protected brand name was placed in the subdomain of an unrelated third-party domain, together with domain-like structure or credential wording that supports impersonation.'
          : 'A protected brand word appears in the subdomain of an unrelated domain, but the hostname looks like an ordinary business or community name and shows no credential or verification wording. This is weak evidence on its own.',
        evidence: lookalike.evidence,
        scoreContribution: isStrong ? 50 : 10,
        source: 'local_heuristic',
      });
    } else if (lookalike.matchedType === 'deceptive_combo') {
      const isStrong = lookalike.confidence === 'high';
      findings.push({
        id: 'LOOKALIKE_DECEPTIVE_COMBO',
        severity: isStrong ? 'high' : 'low',
        title: isStrong
          ? `Hyphenated Brand Combination (${lookalike.brandName})`
          : `Brand Word in Hyphenated Domain (${lookalike.brandName})`,
        explanation: isStrong
          ? 'The domain combines a protected brand name with hyphenated security or account wording on an unaffiliated domain, a common phishing pattern.'
          : 'The domain uses a protected brand word next to ordinary hyphenated words but without security or account wording. Many legitimate businesses use such names, so this is weak evidence on its own.',
        evidence: lookalike.evidence,
        scoreContribution: isStrong ? 45 : 15,
        source: 'local_heuristic',
      });
    } else if (lookalike.matchedType === 'edit_distance') {
      findings.push({
        id: 'LOOKALIKE_TYPOSQUAT',
        severity: 'medium',
        title: `Potential Typosquatting of ${lookalike.brandName}`,
        explanation:
          'The domain name differs by only 1 or 2 characters from a widely used brand name.',
        evidence: lookalike.evidence,
        scoreContribution: 35,
        source: 'local_heuristic',
      });
    }
  }

  // 8. Abnormal Hostname Length or Excessive Hyphens
  // Punycode hostnames contain encoding hyphens (xn--), so scoring them again here
  // would double-count the same representation quirk.
  if (!norm.isPunycode && !isKnownSafe && (dom.isUnusuallyLong || dom.hyphenCount >= 3)) {
    findings.push({
      id: 'UNUSUAL_HOSTNAME_COMPLEXITY',
      severity: 'low',
      title: 'Unusually Complex or Hyphenated Hostname',
      explanation:
        'The hostname exhibits high length or multiple hyphens, which is a characteristic commonly observed in automated phishing domain generators.',
      evidence: `Length: ${norm.hostname.length} chars, Hyphens: ${dom.hyphenCount}`,
      scoreContribution: 15,
      source: 'local_heuristic',
    });
  }

  // 9. Known URL Shortener
  if (norm.registrableDomain && KNOWN_SHORTENERS.has(norm.registrableDomain.toLowerCase())) {
    findings.push({
      id: 'URL_SHORTENER_MASKING',
      severity: 'info',
      title: 'URL Shortener In Use',
      explanation:
        'This link uses a shortening service that obscures the real destination. PhishGuard cannot verify the underlying target page until redirection occurs.',
      evidence: `Shortener domain: ${norm.registrableDomain}`,
      scoreContribution: 5,
      source: 'local_heuristic',
    });
  }

  // 10. Non-Standard Web Port (loopback and local LAN hosts are exempt)
  if (norm.port && !STANDARD_WEB_PORTS.has(norm.port) && !isPrivateNet) {
    findings.push({
      id: 'UNUSUAL_PORT',
      severity: 'medium',
      title: 'Non-Standard Web Port',
      explanation:
        `The destination connects via a non-standard port (:${norm.port}). Phishing hosts, trojan downloaders, and malware C2 servers commonly use non-standard ports to bypass standard web filters or run ad-hoc services.`,
      evidence: `Destination port: :${norm.port}`,
      scoreContribution: 25,
      source: 'local_heuristic',
    });
  }

  // 11. Suspicious Open Redirect Parameter
  const redirectInfo = detectSuspiciousRedirectParam(norm);
  if (redirectInfo.hasRedirect) {
    findings.push({
      id: 'SUSPICIOUS_REDIRECT_PARAM',
      severity: 'medium',
      title: 'Suspicious Redirect Parameter',
      explanation:
        'The URL carries a redirect parameter pointing to an external destination. Attackers frequently exploit open-redirect parameters to mask phishing destinations behind a legitimate-looking initial domain.',
      evidence: `Parameter '${redirectInfo.paramKey}' targets external host '${redirectInfo.targetHost}'`,
      scoreContribution: 25,
      source: 'local_heuristic',
    });
  }

  // 12. Insecure Plain HTTP Authentication / Credential Endpoint
  // Loopback dev servers and private LAN/router admin portals legitimately run plain HTTP.
  if (!isPrivateNet && detectInsecureHttpAuth(norm)) {
    findings.push({
      id: 'INSECURE_HTTP_CREDENTIAL_FORM',
      severity: 'medium',
      title: 'Unencrypted HTTP Authentication Endpoint',
      explanation:
        'The destination serves an authentication or credential endpoint over plain, unencrypted HTTP without TLS encryption. Authentic services require HTTPS for sensitive account portals, whereas phishing kits frequently run over plain HTTP.',
      evidence: `Protocol is unencrypted '${norm.protocol}' with sensitive authentication path or keyword`,
      scoreContribution: 30,
      source: 'local_heuristic',
    });
  }

  // === Client-Side DOM Inspection Signals ===
  if (domSignals) {
    // Independent evidence already established by this point: a medium-or-strong URL
    // finding, a brand claimed on a foreign domain, or coercive pressure to act.
    const urgentPhrases = domSignals.detectedUrgentPhrases || [];
    const hasCorroboratingEvidence =
      findings.some((f) => f.scoreContribution >= 25) ||
      Boolean(domSignals.brandMismatch) ||
      urgentPhrases.length >= 2 ||
      (urgentPhrases.length > 0 && domSignals.hasPasswordField) ||
      norm.protocol === 'http:' ||
      norm.isIp;

    // Evaluate external form submission in context before grading related rules.
    const crossOriginAssessment =
      domSignals.hasCrossOriginForm && domSignals.crossOriginFormAction
        ? classifyCrossOriginFormAction(
            domSignals.crossOriginFormAction,
            norm.registrableDomain.toLowerCase(),
            domSignals.hasPasswordField,
            hasCorroboratingEvidence
          )
        : null;
    const hasSuspiciousCrossOrigin = crossOriginAssessment?.context === 'credential_submission';

    // Evidence that establishes deceptive identity without relying on the credential
    // fields themselves. Used so password evidence is not reused as its own corroboration.
    const hasIndependentIdentityEvidence = findings.some(
      (f) =>
        f.id.startsWith('LOOKALIKE_') ||
        f.id === 'CREDENTIALS_IN_URL' ||
        f.id === 'LOCAL_THREAT_FEED_MATCH' ||
        f.id === 'EXTERNAL_SAFE_BROWSING_MATCH'
    );

    // 13. Brand Hostname Mismatch in Page Content
    if (domSignals.brandMismatch) {
      findings.push({
        id: 'DOM_BRAND_HOST_MISMATCH',
        severity: 'high',
        title: `Brand Impersonation in Page Content (${domSignals.brandMismatch.claimedBrand})`,
        explanation: `The page title or main heading presents itself as '${domSignals.brandMismatch.claimedBrand}', but the actual website domain is '${norm.hostname}', which has no affiliation with this brand.`,
        evidence: `Content claims '${domSignals.brandMismatch.claimedBrand}', actual destination host is '${norm.registrableDomain || norm.hostname}'`,
        scoreContribution: 45,
        source: 'dom_inspection',
      });
    }

    // 14. Cross-Origin Form Action (assessed in context)
    if (crossOriginAssessment) {
      findings.push({
        id: 'DOM_CROSS_ORIGIN_FORM_ACTION',
        severity: crossOriginAssessment.severity,
        title: crossOriginAssessment.title,
        explanation: crossOriginAssessment.explanation,
        evidence: `Form on '${norm.hostname}' posts to external '${domSignals.crossOriginFormAction}'`,
        scoreContribution: crossOriginAssessment.scoreContribution,
        source: 'dom_inspection',
      });
    }

    // 15. Urgent / Threatening Social Engineering Language
    if (domSignals.detectedUrgentPhrases && domSignals.detectedUrgentPhrases.length > 0) {
      // Coercive wording is common in security awareness material, quoted examples, and
      // genuine account/billing notices on real sites. It is high severity only when an
      // independent deceptive-identity or credential-exfiltration signal is already present.
      const hasIndependentDeception =
        Boolean(domSignals.brandMismatch) ||
        hasSuspiciousCrossOrigin ||
        hasIndependentIdentityEvidence;
      const isHighSeverity = hasIndependentDeception;

      if (isKnownSafe && !hasIndependentDeception) {
        findings.push({
          id: 'DOM_URGENT_DECEPTION_LANGUAGE',
          severity: 'info',
          title: 'Account Warning Wording on Known-Safe Domain',
          explanation:
            'The page contains account-status or suspension wording on a known legitimate domain without deceptive identity or cross-origin credential exfiltration.',
          evidence: `Detected phrases: [${domSignals.detectedUrgentPhrases.join(', ')}]`,
          scoreContribution: 0,
          source: 'dom_inspection',
        });
      } else {
        findings.push({
          id: 'DOM_URGENT_DECEPTION_LANGUAGE',
          severity: isHighSeverity ? 'high' : 'medium',
          title: 'Coercive Social Engineering Text',
          explanation: isHighSeverity
            ? 'The page combines high-pressure language about account suspension or immediate restriction with other deception indicators, a pattern used to rush victims into entering credentials.'
            : 'The page uses high-pressure wording that resembles common phishing lures. Security-awareness content and quoted examples use the same language, so this is reported as context and is not treated as phishing on its own.',
          evidence: `Detected coercive phrases: [${domSignals.detectedUrgentPhrases.join(', ')}]`,
          scoreContribution: isHighSeverity ? 30 : 20,
          source: 'dom_inspection',
        });
      }
    }

    // 16. Password Field on Suspicious or Non-SSL Page
    if (domSignals.hasPasswordField) {
      const privateDevExempt =
        isPrivateNet && !domSignals.brandMismatch && !hasIndependentIdentityEvidence;

      if ((norm.protocol === 'http:' || norm.isIp) && !privateDevExempt) {
        findings.push({
          id: 'DOM_UNENCRYPTED_PASSWORD_INPUT',
          severity: 'high',
          title: 'Insecure Password Input on Unencrypted Host',
          explanation: 'The page collects password credentials over plain unencrypted HTTP or a direct IP address, exposing credentials to network interception.',
          evidence: `Found ${domSignals.passwordFieldCount} password field(s) on '${norm.protocol}//${norm.hostname}'`,
          scoreContribution: 30,
          source: 'dom_inspection',
        });
      } else if (hasIndependentIdentityEvidence) {
        // Only independent hostname/reputation evidence may add credential-collection
        // weight here. A cross-origin form or coercive text that already treats this
        // password as its evidence must not be counted a second time.
        findings.push({
          id: 'DOM_PASSWORD_FIELD_ON_SUSPICIOUS_PAGE',
          severity: 'medium',
          title: 'Password Field on Independently Deceptive Host',
          explanation:
            'The page collects a password on a hostname that independently matched a brand-deception or reputation rule.',
          evidence: `Found ${domSignals.passwordFieldCount} password field(s)`,
          scoreContribution: 15,
          source: 'dom_inspection',
        });
      }
    }

    // 17. Hidden or Covert Iframe
    if (domSignals.hasHiddenIframe) {
      const isPlainInsecurePublicHttp =
        norm.protocol === 'http:' &&
        !dom.isPrivateOrLocalIp &&
        !dom.isDocumentationOrReservedIp &&
        norm.hostname !== 'localhost' &&
        norm.hostname !== '127.0.0.1';
      const isPublicRawIp =
        norm.isIp && !dom.isPrivateOrLocalIp && !dom.isDocumentationOrReservedIp;
      const hasOtherThreats =
        domSignals.hasPasswordField ||
        domSignals.brandMismatch ||
        hasSuspiciousCrossOrigin ||
        isPublicRawIp ||
        isPlainInsecurePublicHttp ||
        domSignals.isInertSimulation;

      const isSimOnly = domSignals.isInertSimulation && !domSignals.hasPasswordField && !domSignals.brandMismatch;

      findings.push({
        id: 'DOM_HIDDEN_IFRAME',
        severity: hasOtherThreats ? (isSimOnly ? 'low' : 'medium') : 'info',
        title: hasOtherThreats ? 'Suspicious Covert Iframe Detected' : 'Embedded Invisible Frame',
        explanation: hasOtherThreats
          ? 'The page embeds a hidden or zero-dimension iframe targeting an unverified foreign destination. Attackers frequently use covert iframes for clickjacking, drive-by script execution, or background exfiltration.'
          : 'The page embeds an invisible or zero-dimension frame for background integration.',
        evidence: domSignals.hiddenIframeSrc
          ? `Detected covert iframe targeting foreign host '${domSignals.hiddenIframeSrc}'`
          : 'Detected covert hidden iframe targeting an unverified destination',
        scoreContribution: hasOtherThreats ? (isSimOnly ? 15 : 20) : 0,
        source: 'dom_inspection',
      });
    }

    // 18. Educational Simulation Notice
    if (domSignals.isInertSimulation) {
      findings.push({
        id: 'DOM_INERT_SIMULATION_NOTICE',
        severity: 'info',
        title: 'Educational Simulation Test Fixture',
        explanation: 'This page is identified as an inert educational simulation test fixture. Form submissions are prevented.',
        evidence: 'Simulation test marker detected in document structure',
        scoreContribution: 0,
        source: 'dom_inspection',
      });
    }
  }

  return findings;
}
