import { NormalizedUrl } from '../types';

export interface DomainAnalysis {
  subdomainDepth: number;
  subdomainLabels: string[];
  isHighRiskTld: boolean;
  hyphenCount: number;
  hasConsecutiveHyphens: boolean;
  isUnusuallyLong: boolean;
  hasSuspiciousKeywordsInSubdomain: boolean;
  detectedKeywords: string[];
  isPrivateOrLocalIp: boolean;
  isDocumentationOrReservedIp: boolean;
  isReservedDocumentationDomain: boolean;
}

// Common TLDs with historically disproportionate phishing or malware abuse rates
const HIGH_RISK_TLDS = new Set([
  'top',
  'xyz',
  'work',
  'loan',
  'click',
  'country',
  'stream',
  'gq',
  'cf',
  'ml',
  'ga',
  'tk',
  'zip',
  'mov',
  'cam',
  'fit',
  'surf',
  'buzz',
]);

// Sensitive authentication & security tokens that attackers often place in subdomains
const SENSITIVE_SUBDOMAIN_TOKENS = [
  'login',
  'signin',
  'verify',
  'verification',
  'secure',
  'security',
  'account',
  'banking',
  'authenticate',
  'auth',
  'portal',
  'billing',
  'wallet',
  'confirm',
  'update',
  'support',
];

/**
 * Loopback development hosts. Used for narrowly scoped exemptions (transport and port
 * heuristics), never for identity or deception rules.
 */
export function isLoopbackHostname(hostname: string): boolean {
  const host = (hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  return (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.startsWith('127.') ||
    host === '::1' ||
    host === '0:0:0:0:0:0:0:1'
  );
}

/**
 * Checks whether an IP address is private, loopback, or link-local.
 */
export function isPrivateOrLocal(ip: string, version: 4 | 6 | null): boolean {
  if (version === 4) {
    const parts = ip.split('.').map((p) => parseInt(p, 10));
    if (parts.length !== 4) return false;
    // 127.0.0.0/8 (loopback)
    if (parts[0] === 127) return true;
    // 10.0.0.0/8 (private)
    if (parts[0] === 10) return true;
    // 172.16.0.0/12 (private: 172.16.0.0 - 172.31.255.255)
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    // 192.168.0.0/16 (private)
    if (parts[0] === 192 && parts[1] === 168) return true;
    // 169.254.0.0/16 (link-local)
    if (parts[0] === 169 && parts[1] === 254) return true;
    // 0.0.0.0
    if (parts[0] === 0) return true;
    return false;
  }
  if (version === 6) {
    const clean = ip.replace(/^\[|\]$/g, '').toLowerCase();
    return clean === '::1' || clean === '::' || clean.startsWith('fe80:') || clean.startsWith('fc00:');
  }
  return false;
}

/**
 * Checks whether an IP address belongs to RFC 5737 / RFC 3849 documentation and testing ranges.
 */
export function isDocumentationOrReservedIp(ip: string, version: 4 | 6 | null): boolean {
  if (version === 4) {
    const parts = ip.split('.').map((p) => parseInt(p, 10));
    if (parts.length !== 4) return false;
    // 192.0.2.0/24 (TEST-NET-1)
    if (parts[0] === 192 && parts[1] === 0 && parts[2] === 2) return true;
    // 198.51.100.0/24 (TEST-NET-2)
    if (parts[0] === 198 && parts[1] === 51 && parts[2] === 100) return true;
    // 203.0.113.0/24 (TEST-NET-3)
    if (parts[0] === 203 && parts[1] === 0 && parts[2] === 113) return true;
    return false;
  }
  if (version === 6) {
    const clean = ip.replace(/^\[|\]$/g, '').toLowerCase();
    // 2001:db8::/32 (RFC 3849 documentation)
    return clean.startsWith('2001:db8:') || clean.startsWith('2001:0db8:');
  }
  return false;
}

/**
 * Checks whether a domain uses an RFC 2606 reserved TLD (.test, .example, .invalid, .localhost).
 */
export function isReservedDocumentationDomain(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return (
    lower === 'localhost' ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.test') ||
    lower.endsWith('.example') ||
    lower.endsWith('.invalid')
  );
}

/**
 * Analyzes structural and syntactic properties of the domain.
 */
export function analyzeDomain(norm: NormalizedUrl): DomainAnalysis {
  if (!norm.isSupported || !norm.hostname) {
    return {
      subdomainDepth: 0,
      subdomainLabels: [],
      isHighRiskTld: false,
      hyphenCount: 0,
      hasConsecutiveHyphens: false,
      isUnusuallyLong: false,
      hasSuspiciousKeywordsInSubdomain: false,
      detectedKeywords: [],
      isPrivateOrLocalIp: false,
      isDocumentationOrReservedIp: false,
      isReservedDocumentationDomain: false,
    };
  }

  const isPrivateOrLocalIp = norm.isIp ? isPrivateOrLocal(norm.hostname, norm.ipVersion) : false;
  const isDocIp = norm.isIp ? isDocumentationOrReservedIp(norm.hostname, norm.ipVersion) : false;
  const isDocDomain = isReservedDocumentationDomain(norm.hostname);

  // Subdomain analysis
  const subdomainLabels = norm.subdomain ? norm.subdomain.split('.').filter(Boolean) : [];
  const subdomainDepth = subdomainLabels.length;

  // High risk TLD check
  const isHighRiskTld = HIGH_RISK_TLDS.has(norm.publicSuffix.toLowerCase());

  // Hyphens in full hostname
  const hyphenCount = (norm.hostname.match(/-/g) || []).length;
  const hasConsecutiveHyphens = norm.hostname.includes('--') && !norm.isPunycode;

  // Unusually long hostnames (> 45 chars is rare for benign domains)
  const isUnusuallyLong = norm.hostname.length > 45;

  // Sensitive keywords inside subdomains
  const detectedKeywords: string[] = [];
  if (norm.subdomain) {
    const subLower = norm.subdomain.toLowerCase();
    for (const token of SENSITIVE_SUBDOMAIN_TOKENS) {
      // Look for whole token or delimiter-separated token
      const regex = new RegExp(`(^|[-._])${token}([-._]|$)`, 'i');
      if (regex.test(subLower)) {
        detectedKeywords.push(token);
      }
    }
  }

  return {
    subdomainDepth,
    subdomainLabels,
    isHighRiskTld,
    hyphenCount,
    hasConsecutiveHyphens,
    isUnusuallyLong,
    hasSuspiciousKeywordsInSubdomain: detectedKeywords.length > 0,
    detectedKeywords,
    isPrivateOrLocalIp,
    isDocumentationOrReservedIp: isDocIp,
    isReservedDocumentationDomain: isDocDomain,
  };
}
