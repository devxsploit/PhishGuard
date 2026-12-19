import { parse } from 'tldts';
import { DomSignals } from '../types';
import { isKnownSafeDomain } from '../engine/known-safe-domains';
import { PROTECTED_BRANDS } from '../engine/lookalike-detector';

// High-confidence urgent coercive phrases commonly employed in phishing kits
export const URGENT_COERCIVE_PHRASES = [
  'account will be suspended within 24 hours',
  'action required within 24 hours',
  'immediate action required within 24 hours',
  'immediate action required to prevent',
  'immediate action required to keep',
  'immediate action required to avoid',
  'urgent: your account will be suspended',
  'critical: your account will be suspended',
  'confirm your identity immediately',
  'unauthorized access detected: verify',
  'security alert: verify your account',
  'your account will be suspended',
  'account will be permanently suspended',
  'account will be suspended',
  'access has been restricted due to',
  'temporary suspension notice',
  'critical security warning: verify',
  'immediate action required',
  'urgent action required',
];

/**
 * Selectors for user-generated content, conversation histories, discussion messages,
 * code blocks, and markdown renderings that must NEVER be confused with page identity or site banners.
 */
export const USER_CONTENT_SELECTOR = [
  'article',
  '[role="article"]',
  '[data-message-author-role]',
  '[data-testid*="conversation"]',
  '[data-testid*="message"]',
  '[data-testid*="history"]',
  '.chat-message',
  '.conversation-turn',
  '.prose',
  '.markdown',
  'blockquote',
  'q',
  'cite',
  'nav',
  'aside',
  '[role="navigation"]',
  '[role="complementary"]',
  '.sidebar',
  '.history',
  '.comment',
  '.user-content',
  '[contenteditable="true"]',
  'footer',
  '[role="contentinfo"]',
].join(', ');

export const NON_CONTENT_ELEMENTS_SELECTOR = [
  'script',
  'style',
  'template',
  'noscript',
  'svg',
  'canvas',
  'audio',
  'video',
  'pre',
  'code',
  'kbd',
  'samp',
  'textarea',
  'input',
  'select',
  '[aria-hidden="true"]',
  '[id*="phishguard"]',
  '[class*="phishguard"]',
  '[data-phishguard-extension]',
].join(', ');

const EXCLUDED_BODY_TEXT_SELECTOR = [NON_CONTENT_ELEMENTS_SELECTOR, USER_CONTENT_SELECTOR].join(', ');

/** Read the same text as a filtered body clone without allocating a second DOM tree. */
const phrases = [...URGENT_COERCIVE_PHRASES].sort((a, b) => b.length - a.length);

function inspectBodyText(body: HTMLElement) {
  const matches = new Set<string>();
  let simulation = false;
  let tail = '';
  let buffer = '';
  const chunkSize = 16384;

  function flush() {
    const text = tail + buffer.toLowerCase();
    simulation ||= text.includes('educational test fixture');
    for (const phrase of phrases) {
      if (matches.has(phrase)) continue;
      // Only evaluate matches ending in new text, with the preceding negation context intact.
      let idx = text.indexOf(phrase, Math.max(0, tail.length - phrase.length + 1));
      while (idx !== -1) {
        if (!/\b(no|not|without|zero)\s*$/.test(text.slice(Math.max(0, idx - 15), idx))) {
          matches.add(phrase);
          break;
        }
        idx = text.indexOf(phrase, idx + 1);
      }
    }
    tail = text.slice(-phrases[0].length - 15);
    buffer = '';
  }

  let node: Node | null = body.firstChild;

  while (node) {
    if (node.nodeType === node.TEXT_NODE || node.nodeType === node.CDATA_SECTION_NODE) {
      const value = node.nodeValue || '';
      for (let i = 0; i < value.length;) {
        const end = Math.min(value.length, i + chunkSize - buffer.length);
        buffer += value.slice(i, end);
        i = end;
        if (buffer.length === chunkSize) flush();
      }
    }

    const excludeChildren =
      node.nodeType === node.ELEMENT_NODE && (node as Element).matches(EXCLUDED_BODY_TEXT_SELECTOR);

    if (!excludeChildren && node.firstChild) {
      node = node.firstChild;
      continue;
    }

    // Advance to the next sibling, or climb out of the finished subtree.
    while (node !== body && !node.nextSibling) {
      node = node.parentNode!;
    }
    node = node === body ? null : node.nextSibling;
  }

  if (buffer) flush();
  const detected: string[] = [];
  for (const phrase of phrases) {
    if (matches.has(phrase) && !detected.some(longer => longer.includes(phrase))) detected.push(phrase);
  }
  return { detected, simulation };
}

export function isZeroOpacity(style: string): boolean {
  return /(?:^|;|\s)opacity\s*:\s*0(?:\.0+)?(?:\s*!important)?(?:\s*;|\s*$)/i.test(style);
}

// Well-known third-party providers that legitimately embed invisible or zero-dimension iframes
// for anti-abuse verification (Cloudflare Turnstile, reCAPTCHA, hCaptcha), payment 3D-Secure (Stripe, PayPal),
// measurement (GTM), telemetry, and federated identity / SSO token maintenance.
const LEGITIMATE_IFRAME_DOMAINS = [
  'cloudflare.com',
  'challenges.cloudflare.com',
  'recaptcha.net',
  'google.com',
  'gstatic.com',
  'googleapis.com',
  'hcaptcha.com',
  'stripe.com',
  'stripe.network',
  'paypal.com',
  'braintreegateway.com',
  'arkoselabs.com',
  'auth0.com',
  'microsoft.com',
  'microsoftonline.com',
  'live.com',
  'office.com',
  'okta.com',
  'googletagmanager.com',
  'doubleclick.net',
  'openai.com',
  'oaistatic.com',
  'oaiusercontent.com',
  'statsig.com',
  'statsigapi.net',
  'sentry.io',
  'datadoghq.com',
  'intercom.io',
  'intercomcdn.com',
  'segment.com',
  'segment.io',
  'youtube.com',
  'youtube-nocookie.com',
  'vimeo.com',
  'zendesk.com',
  'zdassets.com',
  'hubspot.com',
  'hsforms.com',
  'adyen.com',
  'razorpay.com',
  'cashfree.com',
  'checkout.com',
  'apple.com',
  'icloud.com',
  'github.com',
  'discord.com',
  'crisp.chat',
  'freshdesk.com',
  'launchdarkly.com',
  'amplitude.com',
  'mixpanel.com',
  'cloudflareinsights.com',
  'clarity.ms',
  'hotjar.com',
];

export function isLegitimateHiddenIframe(
  iframe: Element,
  currentRegDomain: string,
  currentUrlStr: string
): boolean {
  const rawSrc = (iframe.getAttribute('src') || '').trim();

  // 1. Browser extension / client framework injected iframes
  if (
    rawSrc.startsWith('chrome-extension://') ||
    rawSrc.startsWith('moz-extension://') ||
    rawSrc.startsWith('edge://') ||
    rawSrc.startsWith('brave://') ||
    iframe.hasAttribute('data-extension') ||
    iframe.hasAttribute('data-injected') ||
    (iframe.id && iframe.id.toLowerCase().includes('extension'))
  ) {
    return true;
  }

  // 2. Inert, sandboxed, or inline frames
  if (
    !rawSrc ||
    rawSrc === 'about:blank' ||
    rawSrc.startsWith('javascript:void(0)') ||
    rawSrc.startsWith('data:') ||
    iframe.hasAttribute('srcdoc') ||
    iframe.getAttribute('sandbox') !== null
  ) {
    return true;
  }

  // 3. Blob URLs originating from the same site
  if (rawSrc.startsWith('blob:')) {
    try {
      const inner = rawSrc.replace(/^blob:/, '');
      const parsed = new URL(inner);
      if (
        parsed.hostname === currentRegDomain ||
        parsed.hostname.endsWith('.' + currentRegDomain)
      ) {
        return true;
      }
    } catch {
      return true; // Local blob
    }
  }

  try {
    const resolved = new URL(rawSrc, currentUrlStr);
    const host = resolved.hostname.toLowerCase();

    // 4. Same registrable domain or internal relative navigation
    const parsed = parse(host);
    const iframeRegDomain = parsed.domain ? parsed.domain.toLowerCase() : host;
    if (currentRegDomain && (iframeRegDomain === currentRegDomain || host.endsWith('.' + currentRegDomain))) {
      return true;
    }

    // 5. Recognized security, authentication, anti-bot, payment, or analytics infrastructure
    for (const legitDomain of LEGITIMATE_IFRAME_DOMAINS) {
      if (host === legitDomain || host.endsWith('.' + legitDomain)) {
        return true;
      }
    }
  } catch {
    // Unparseable src - proceed to flag if hidden
  }

  return false;
}

function isElementVisible(el: Element): boolean {
  if (el.getAttribute('hidden') !== null) return false;
  const style = el.getAttribute('style') || '';
  if (
    style.includes('display: none') ||
    style.includes('display:none') ||
    style.includes('visibility: hidden') ||
    style.includes('visibility:hidden') ||
    isZeroOpacity(style)
  ) {
    return false;
  }
  const hiddenAncestor = el.closest(
    '[hidden], [style*="display: none"], [style*="display:none"], [style*="visibility: hidden"], .scenario-card:not(.active)'
  );
  if (hiddenAncestor) return false;
  return true;
}

/**
 * Deterministically inspects a DOM Document to extract client-side phishing and deception indicators.
 * Operates purely in-memory on the provided Document object.
 */
export function inspectDom(doc: Document, currentUrlStr: string): DomSignals {
  let currentHost = '';
  let currentRegDomain = '';

  try {
    const currentParsed = new URL(currentUrlStr);
    currentHost = currentParsed.hostname.toLowerCase();
    const tld = parse(currentHost);
    currentRegDomain = tld.domain ? tld.domain.toLowerCase() : currentHost;
  } catch {
    // If invalid URL, proceed with empty base
  }

  // 1. Password input detection
  const allPasswordInputs = Array.from(doc.querySelectorAll('input[type="password"]'));
  const visiblePasswordInputs = allPasswordInputs.filter(isElementVisible);
  const passwordFieldCount = visiblePasswordInputs.length;
  const hasPasswordField = passwordFieldCount > 0;

  // 2. Form actions & cross-origin check
  const allForms = Array.from(doc.querySelectorAll('form'));
  const visibleForms = allForms.filter(isElementVisible);
  const hasForm = visibleForms.length > 0;
  let crossOriginFormAction: string | undefined;
  let formAction: string | undefined;

  for (const form of visibleForms) {
    const rawAction = form.getAttribute('action');
    if (rawAction) {
      formAction = rawAction;
      try {
        const resolved = new URL(rawAction, currentUrlStr);
        if (
          (resolved.protocol === 'http:' || resolved.protocol === 'https:') &&
          currentHost &&
          resolved.hostname.toLowerCase() !== currentHost
        ) {
          const actionTld = parse(resolved.hostname);
          const actionRegDomain = actionTld.domain ? actionTld.domain.toLowerCase() : resolved.hostname.toLowerCase();

          // If action domain differs from current page domain
          if (actionRegDomain !== currentRegDomain) {
            crossOriginFormAction = resolved.origin + resolved.pathname;
            break;
          }
        }
      } catch {
        // Unparseable action
      }
    }
  }

  // 3. Urgent coercive language detection
  const textSignals = doc.body ? inspectBodyText(doc.body) : { detected: [], simulation: false };
  const detectedUrgentPhrases = textSignals.detected;

  // 4. Page title and brand-mismatch check
  const rawPageTitle = (doc.title || '').trim();
  let claimedBrand: string | undefined;
  let brandMismatch: { claimedBrand: string; actualDomain: string } | undefined;

  // Strong informational cues plus contextual structure. Generic words such as
  // "review", "test" or "example" must not suppress brand checks on their own.
  const INFORMATIONAL_TOPIC_REGEX = /\b(phishing|scam|examples?|tutorial|guide|docs|documentation)\b/i;
  const INFORMATIONAL_CONTEXT_REGEX = /\b(how to|what is|guide to|explained|spot|awareness|prevention|protect yourself)\b/i;

  // Extract site identity from title (checking for suffix like "- ChatGPT", "| Wikipedia")
  let titleBrandAssertion = rawPageTitle;
  const titleSeparators = [' - ', ' | ', ' — ', ' :: '];
  for (const sep of titleSeparators) {
    if (titleBrandAssertion.includes(sep)) {
      const parts = titleBrandAssertion.split(sep);
      const lastPart = parts[parts.length - 1].trim().toLowerCase();
      // If the suffix matches the current site's hostname or registrable domain (e.g. "ChatGPT" on chatgpt.com)
      if (currentRegDomain && (currentRegDomain.includes(lastPart) || lastPart.includes(currentRegDomain.split('.')[0]))) {
        // Host identity is the suffix, not the topic in front
        titleBrandAssertion = lastPart;
        break;
      }
    }
  }

  // Only consider primary site identity headings (outside user-generated content / articles / sidebars)
  const candidateHeadings: string[] = [];
  const primaryH1s = Array.from(doc.querySelectorAll('header h1, [role="banner"] h1, body > h1, main > h1'));
  const filteredH1s = primaryH1s.filter((h) => isElementVisible(h) && !h.closest(USER_CONTENT_SELECTOR));
  for (const h of filteredH1s) {
    candidateHeadings.push((h.textContent || '').trim());
  }

  // If no top-level header H1 found, check if any visible H1 exists outside user content
  if (candidateHeadings.length === 0) {
    const allH1s = Array.from(doc.querySelectorAll('h1')).filter(
      (h) => isElementVisible(h) && !h.closest(USER_CONTENT_SELECTOR)
    );
    for (const h of allH1s) {
      candidateHeadings.push((h.textContent || '').trim());
    }
  }

  const combinedHeaderStr = [titleBrandAssertion, ...candidateHeadings].join(' ').toLowerCase();
  const hasStrongInformationalCue = INFORMATIONAL_TOPIC_REGEX.test(combinedHeaderStr);
  const hasArticleContainer = Boolean(doc.querySelector('article, [role="article"]'));

  // In order for a brand claim to constitute phishing impersonation, the page must
  // actually collect credentials (or post a form off-origin). A generic email input in
  // a newsletter or contact form is NOT credential collection: treating it as such
  // flagged ordinary businesses whose names happen to contain a brand word.
  const hasPasswordOrCredentialInput =
    hasPasswordField ||
    !!doc.querySelector(
      'input[name*="pass" i], input[id*="pass" i], input[name*="pwd" i], input[id*="pwd" i], input[name*="login" i], input[name*="username" i], input[name*="otp" i], input[id*="otp" i], input[name*="mfa" i], input[name*="2fa" i], input[name*="recovery" i], input[id*="recovery" i], input[name*="passcode" i], input[name*="security-code" i], input[name*="verification-code" i], input[autocomplete="current-password"], input[autocomplete="new-password"], input[autocomplete="one-time-code"], input[autocomplete="cc-number"]'
    );
  const hasCredentialLure = hasPasswordOrCredentialInput || !!crossOriginFormAction;

  if (currentHost) {
    const isKnownSafeSite = isKnownSafeDomain(currentRegDomain);

    for (const brand of PROTECTED_BRANDS) {
      const allowedDomains = [brand.primaryDomain, ...(brand.aliases || [])].map((d) => d.toLowerCase());
      const isAuthentic = allowedDomains.includes(currentRegDomain);

      // Check if page claims brand name in title or primary site header
      let claimsBrand = false;
      for (const kw of brand.keywords) {
        const regex = new RegExp(`(^|[-._\\s])${kw}([-._\\s]|$)`, 'i');
        if (regex.test(combinedHeaderStr)) {
          // Only exempt genuinely informational content: a strong topic cue must also
          // appear in an article/documentation structure or an explanatory heading.
          const isDiscussion =
            hasStrongInformationalCue &&
            (hasArticleContainer || INFORMATIONAL_CONTEXT_REGEX.test(combinedHeaderStr));
          if (!isDiscussion) {
            claimsBrand = true;
            break;
          }
        }
      }

      if (claimsBrand) {
        claimedBrand = brand.name;
        // Brand mismatch is only an attack when an unauthentic, non-known-safe domain pairs
        // brand claiming with a credential lure or raw IP. Known-safe platforms (e.g. Coursera,
        // Udemy, StackOverflow, GitHub) legitimately host brand-titled pages alongside their own auth forms.
        if (!isAuthentic && !isKnownSafeSite && (hasCredentialLure || !currentRegDomain || currentHost === 'localhost')) {
          brandMismatch = {
            claimedBrand: brand.name,
            actualDomain: currentRegDomain || currentHost,
          };
          break;
        }
      }
    }
  }

  // 5. Hidden or Covert Iframe Detection
  const iframes = doc.querySelectorAll('iframe');
  let hasHiddenIframe = false;
  let hiddenIframeSrc: string | undefined;

  for (const iframe of Array.from(iframes)) {
    const style = iframe.getAttribute('style') || '';
    const isZeroDimension =
      iframe.getAttribute('width') === '0' ||
      iframe.getAttribute('height') === '0' ||
      iframe.getAttribute('width') === '1' ||
      iframe.getAttribute('height') === '1';

    const isHiddenStyle =
      iframe.getAttribute('hidden') !== null ||
      style.includes('display: none') ||
      style.includes('display:none') ||
      style.includes('visibility: hidden') ||
      style.includes('visibility:hidden') ||
      isZeroOpacity(style) ||
      isZeroDimension;

    if (isHiddenStyle) {
      if (!isLegitimateHiddenIframe(iframe, currentRegDomain, currentUrlStr)) {
        hasHiddenIframe = true;
        hiddenIframeSrc = iframe.getAttribute('src') || 'unspecified_external_source';
        break;
      }
    }
  }

  // 6. Educational simulation marker
  const isSimulation = !!doc.querySelector('[data-phishguard-simulation]') || textSignals.simulation;

  return {
    hasPasswordField,
    passwordFieldCount,
    hasForm,
    formAction,
    crossOriginFormAction,
    hasCrossOriginForm: !!crossOriginFormAction,
    detectedUrgentPhrases,
    pageTitle: rawPageTitle,
    claimedBrand,
    brandMismatch,
    hasHiddenIframe,
    hiddenIframeSrc,
    isInertSimulation: isSimulation,
  };
}
