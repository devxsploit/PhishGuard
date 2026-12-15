import { parse } from 'tldts';
import { NormalizedUrl } from '../types';
import { toUnicodeDomain } from './punycode';

/**
 * List of query parameter names commonly carrying authentication credentials or private keys.
 * These are redacted when generating the sanitized display URL.
 */
const SENSITIVE_QUERY_PARAMS = new Set([
  'token',
  'auth',
  'key',
  'apikey',
  'api_key',
  'secret',
  'access_token',
  'session',
  'session_id',
  'password',
  'pwd',
  'code',
  'sig',
  'signature',
  'bearer',
  'id_token',
  'refresh_token',
  'state',
  'assertion',
  'saml_response',
]);

function isSensitiveParamName(key: string): boolean {
  const lower = key.toLowerCase();
  return (
    SENSITIVE_QUERY_PARAMS.has(lower) ||
    lower.includes('token') ||
    lower.includes('secret') ||
    lower.includes('key') ||
    lower.includes('session') ||
    lower.includes('password') ||
    lower.includes('credential')
  );
}

/**
 * Redacts credential-bearing values from a URL fragment. Fragments are never sent to the
 * destination server, but they are persisted in scan history and included in optional
 * reputation lookups, so OAuth implicit-flow tokens must not survive sanitization.
 */
export function redactFragment(hash: string): string {
  if (!hash || hash === '#') return '';

  const body = hash.startsWith('#') ? hash.slice(1) : hash;

  // Query-like fragments (`#access_token=...`) carry credential parameters.
  if (body.includes('=')) {
    try {
      const params = new URLSearchParams(body);
      let modified = false;
      for (const [key] of Array.from(params.entries())) {
        if (isSensitiveParamName(key)) {
          params.set(key, '[REDACTED]');
          modified = true;
        }
      }
      if (modified) return '#' + params.toString();
    } catch {
      // Fall through to the opaque-fragment check.
    }
  }

  // Short anchors and client-side routes (`#section`, `#/settings`, `#!/inbox`) are harmless.
  if (/^#!?\/[\w\-./?=&%:]*$/.test(hash) || /^#[a-z][a-z0-9_-]{0,39}$/.test(hash)) {
    return hash;
  }

  // Anything that is neither a recognised route nor a conventional lowercase anchor is
  // treated as an opaque fragment value, regardless of length.
  return '#%5BREDACTED%5D';
}

/**
 * URL used for reputation lookups. It deliberately drops the query string and fragment:
 * reputation services only need the destination, and query values often contain search
 * terms, identifiers, or reset tokens that should not leave the browser.
 */
export function buildReputationLookupUrl(norm: NormalizedUrl): string {
  if (!norm.isSupported || !norm.hostname) return '';
  const port = norm.port ? `:${norm.port}` : '';
  return `${norm.protocol}//${norm.hostname}${port}${norm.pathname}`;
}

const UNSUPPORTED_PROTOCOLS = new Set([
  'chrome:',
  'chrome-extension:',
  'edge:',
  'about:',
  'data:',
  'javascript:',
  'file:',
  'view-source:',
  'brave:',
  'opera:',
  'devtools:',
]);

/**
 * Checks if a string is a valid IPv4 address.
 */
export function isIPv4Address(hostname: string): boolean {
  const parts = hostname.split('.');
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return false;
    const num = parseInt(part, 10);
    if (num < 0 || num > 255 || (part.length > 1 && part.startsWith('0'))) {
      return false; // Valid range and no non-canonical leading zero (e.g. 01)
    }
  }
  return true;
}

/**
 * Checks if a string is a valid IPv6 address literal.
 */
export function isIPv6Address(hostname: string): boolean {
  // Strip enclosing brackets if present (e.g., [::1])
  const clean = hostname.startsWith('[') && hostname.endsWith(']')
    ? hostname.slice(1, -1)
    : hostname;

  // Basic RFC 4291 IPv6 structure check
  return /^[0-9a-fA-F:]+$/.test(clean) && clean.includes(':');
}

/**
 * Redacts sensitive parameters from a URL's search string.
 */
export function redactSearchParameters(searchStr: string): string {
  if (!searchStr || searchStr === '?') return '';
  try {
    const params = new URLSearchParams(searchStr);
    let modified = false;

    for (const [key, val] of Array.from(params.entries())) {
      if (isSensitiveParamName(key)) {
        params.set(key, '[REDACTED]');
        modified = true;
      } else if (val.length > 100) {
        // Redact arbitrarily long opaque strings likely containing JWTs
        params.set(key, '[REDACTED_LARGE_PARAM]');
        modified = true;
      }
    }

    return modified ? '?' + params.toString() : searchStr;
  } catch {
    return searchStr;
  }
}

/**
 * Normalizes an arbitrary URL string into a structured, validated NormalizedUrl object.
 */
export function normalizeUrl(rawUrl: string): NormalizedUrl {
  const trimmed = (rawUrl || '').trim();

  // Handle empty or whitespace
  if (!trimmed) {
    return {
      originalUrl: rawUrl,
      sanitizedUrl: '',
      protocol: '',
      hostname: '',
      port: '',
      pathname: '',
      search: '',
      hash: '',
      isIp: false,
      ipVersion: null,
      isPunycode: false,
      unicodeHostname: '',
      registrableDomain: '',
      subdomain: '',
      publicSuffix: '',
      hasCredentials: false,
      isSupported: false,
      unsupportedReason: 'URL cannot be empty.',
    };
  }

  // Pre-parse check for unsupported schemes like javascript: or data:
  for (const proto of UNSUPPORTED_PROTOCOLS) {
    if (trimmed.toLowerCase().startsWith(proto)) {
      return {
        originalUrl: trimmed,
        sanitizedUrl: trimmed.split('?')[0] || trimmed,
        protocol: proto,
        hostname: '',
        port: '',
        pathname: '',
        search: '',
        hash: '',
        isIp: false,
        ipVersion: null,
        isPunycode: false,
        unicodeHostname: '',
        registrableDomain: '',
        subdomain: '',
        publicSuffix: '',
        hasCredentials: false,
        isSupported: false,
        unsupportedReason: `Internal or unsupported browser scheme: ${proto}`,
      };
    }
  }

  let parsed: URL;
  let hasCredentials = false;

  try {
    parsed = new URL(trimmed);
  } catch {
    // If protocol was missing, attempt prepending https://
    try {
      if (!trimmed.includes('://')) {
        parsed = new URL('https://' + trimmed);
      } else {
        throw new Error('Invalid URL format');
      }
    } catch (err: unknown) {
      return {
        originalUrl: trimmed,
        sanitizedUrl: trimmed,
        protocol: '',
        hostname: '',
        port: '',
        pathname: '',
        search: '',
        hash: '',
        isIp: false,
        ipVersion: null,
        isPunycode: false,
        unicodeHostname: '',
        registrableDomain: '',
        subdomain: '',
        publicSuffix: '',
        hasCredentials: false,
        isSupported: false,
        unsupportedReason: `Malformed or unparseable URL: ${(err as Error).message}`,
      };
    }
  }

  // Detect credentials in URL (e.g., https://user:pass@evil.com)
  if (parsed.username || parsed.password) {
    hasCredentials = true;
  }

  // Enforce supported schemes (http and https only for web phishing detection)
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      originalUrl: trimmed,
      sanitizedUrl: parsed.origin + parsed.pathname,
      protocol: parsed.protocol,
      hostname: parsed.hostname,
      port: parsed.port,
      pathname: parsed.pathname,
      search: '',
      hash: '',
      isIp: false,
      ipVersion: null,
      isPunycode: false,
      unicodeHostname: parsed.hostname,
      registrableDomain: '',
      subdomain: '',
      publicSuffix: '',
      hasCredentials,
      isSupported: false,
      unsupportedReason: `Unsupported protocol scheme '${parsed.protocol}'. PhishGuard protects standard web destinations (http/https).`,
    };
  }

  // Clean trailing dots from hostname (e.g., 'example.com.' -> 'example.com')
  let rawHostname = parsed.hostname.toLowerCase();
  while (rawHostname.endsWith('.')) {
    rawHostname = rawHostname.slice(0, -1);
  }

  // Detect IP addresses
  const isV4 = isIPv4Address(rawHostname);
  const isV6 = isIPv6Address(rawHostname);
  const isIp = isV4 || isV6;
  const ipVersion = isV4 ? 4 : isV6 ? 6 : null;

  // Detect punycode
  const isPunycode = rawHostname.includes('xn--');
  const unicodeHostname = toUnicodeDomain(rawHostname);

  // Use Public Suffix List (tldts) to parse registrable domain and subdomains
  const tldInfo = parse(rawHostname);
  const registrableDomain = tldInfo.domain || (isIp ? rawHostname : '');
  const subdomain = tldInfo.subdomain || '';
  const publicSuffix = tldInfo.publicSuffix || '';

  // Redact sensitive search parameters and credential-bearing fragments
  const sanitizedSearch = redactSearchParameters(parsed.search);
  const sanitizedHash = redactFragment(parsed.hash);

  // Construct clean sanitized URL (without credentials and with redacted query)
  let cleanPort = parsed.port;
  if ((parsed.protocol === 'http:' && cleanPort === '80') || (parsed.protocol === 'https:' && cleanPort === '443')) {
    cleanPort = '';
  }

  const portSuffix = cleanPort ? `:${cleanPort}` : '';
  const sanitizedUrl = `${parsed.protocol}//${rawHostname}${portSuffix}${parsed.pathname}${sanitizedSearch}${sanitizedHash}`;

  return {
    originalUrl: trimmed,
    sanitizedUrl,
    protocol: parsed.protocol,
    hostname: rawHostname,
    port: cleanPort,
    pathname: parsed.pathname,
    search: sanitizedSearch,
    hash: sanitizedHash,
    isIp,
    ipVersion,
    isPunycode,
    unicodeHostname,
    registrableDomain,
    subdomain,
    publicSuffix,
    hasCredentials,
    isSupported: true,
  };
}
