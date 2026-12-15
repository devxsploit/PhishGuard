import { NormalizedUrl } from '../types';
import { BENIGN_DICTIONARY_COLLISIONS, isKnownSafeDomain } from './known-safe-domains';
import { toUnicodeDomain } from './punycode';

export interface ProtectedBrand {
  name: string;
  primaryDomain: string; // e.g. 'paypal.com'
  aliases?: string[]; // e.g. ['paypal.me']
  keywords: string[]; // e.g. ['paypal']
}

export interface LookalikeMatch {
  isMatch: boolean;
  brandName: string;
  targetDomain: string;
  matchedType: 'homoglyph' | 'edit_distance' | 'brand_in_subdomain' | 'deceptive_combo';
  similarity: number; // 0 to 1
  evidence: string;
  /**
   * How strongly the domain structure itself supports an impersonation claim.
   * 'low' means a brand word merely appears in a hostname that also looks like an
   * ordinary business name (e.g. 'apple-orchard-farm.com', 'apple.stackexchange.com').
   * Such matches are reported as weak evidence and never warrant a block on their own.
   */
  confidence: 'high' | 'low';
}

/**
 * Words that, next to a protected brand name, turn a hostname into a credible
 * impersonation lure (e.g. 'paypal-security-update', 'apple-id-verify').
 */
export const SECURITY_LURE_TOKENS = [
  'login',
  'signin',
  'verify',
  'verification',
  'secure',
  'security',
  'account',
  'auth',
  'authenticate',
  'confirm',
  'update',
  'billing',
  'payment',
  'support',
  'wallet',
  'recovery',
  'alert',
  'suspended',
  'unlock',
  'password',
  'credential',
];

function hasSecurityLureToken(value: string): boolean {
  for (const token of SECURITY_LURE_TOKENS) {
    const tokenRegex = new RegExp(`(^|[-._])${token}([-._]|$)`, 'i');
    if (tokenRegex.test(value)) return true;
  }
  return false;
}

/**
 * Grades a brand keyword found in a foreign subdomain.
 * High confidence requires domain-like structure ('paypal.com.evil.net') or a
 * corroborating security token ('login-paypal.evil.net', 'apple-id-verify.evil.net').
 */
function gradeSubdomainMatch(subLower: string, keyword: string): 'high' | 'low' | null {
  const tokenRegex = new RegExp(`(^|[-._])${keyword}([-._]|$)`, 'i');
  if (!tokenRegex.test(subLower)) return null;

  // Brand copied together with a public-suffix-looking label, e.g. 'paypal.com.evil.net'
  const brandDotIndex = subLower.indexOf(`${keyword}.`);
  if (brandDotIndex !== -1) {
    const afterBrand = subLower.slice(brandDotIndex + keyword.length + 1);
    const nextLabel = afterBrand.split('.')[0] || '';
    if (/^[a-z0-9-]{2,24}$/.test(nextLabel)) {
      return 'high';
    }
  }

  return hasSecurityLureToken(subLower) ? 'high' : 'low';
}

// Curated list of high-value brands commonly targeted by phishing campaigns
export const PROTECTED_BRANDS: ProtectedBrand[] = [
  {
    name: 'Google',
    primaryDomain: 'google.com',
    aliases: [
      'google.co.in',
      'google.in',
      'google.co.uk',
      'google.ca',
      'google.de',
      'google.fr',
      'google.co.jp',
      'google.com.au',
      'youtube.com',
      'gmail.com',
    ],
    keywords: ['google', 'youtube', 'gmail'],
  },
  {
    name: 'Microsoft',
    primaryDomain: 'microsoft.com',
    aliases: [
      'microsoft.co.uk',
      'live.com',
      'outlook.com',
      'office.com',
      'office365.com',
      'azure.com',
      'microsoftonline.com',
      'onedrive.com',
    ],
    keywords: ['microsoft', 'outlook', 'office365', 'onedrive', 'azure'],
  },
  {
    name: 'Apple',
    primaryDomain: 'apple.com',
    aliases: ['apple.co.uk', 'icloud.com'],
    keywords: ['apple', 'icloud', 'appleid'],
  },
  {
    name: 'PayPal',
    primaryDomain: 'paypal.com',
    aliases: ['paypal.me', 'paypal.co.uk', 'paypal.com.au'],
    keywords: ['paypal'],
  },
  {
    name: 'Amazon',
    primaryDomain: 'amazon.com',
    aliases: [
      'amazon.in',
      'amazon.co.uk',
      'amazon.de',
      'amazon.fr',
      'amazon.es',
      'amazon.it',
      'amazon.co.jp',
      'amazon.ca',
      'amazon.com.au',
      'aws.amazon.com',
    ],
    keywords: ['amazon'],
  },
  {
    name: 'Netflix',
    primaryDomain: 'netflix.com',
    keywords: ['netflix'],
  },
  {
    name: 'Meta / Facebook',
    primaryDomain: 'facebook.com',
    aliases: ['meta.com', 'instagram.com', 'whatsapp.com', 'messenger.com'],
    keywords: ['facebook', 'instagram', 'whatsapp'],
  },
  {
    name: 'GitHub',
    primaryDomain: 'github.com',
    aliases: ['github.io', 'githubusercontent.com'],
    keywords: ['github'],
  },
  {
    name: 'Steam',
    primaryDomain: 'steampowered.com',
    aliases: ['steamcommunity.com'],
    keywords: ['steamcommunity', 'steampowered'],
  },
  {
    name: 'Chase Bank',
    primaryDomain: 'chase.com',
    keywords: ['chase'],
  },
  {
    name: 'Bank of America',
    primaryDomain: 'bankofamerica.com',
    keywords: ['bankofamerica', 'bofa'],
  },
  {
    name: 'Wells Fargo',
    primaryDomain: 'wellsfargo.com',
    keywords: ['wellsfargo'],
  },
  {
    name: 'Dropbox',
    primaryDomain: 'dropbox.com',
    keywords: ['dropbox'],
  },
  {
    name: 'Coinbase',
    primaryDomain: 'coinbase.com',
    keywords: ['coinbase'],
  },
  {
    name: 'Binance',
    primaryDomain: 'binance.com',
    keywords: ['binance'],
  },
  {
    name: 'Cisco',
    primaryDomain: 'cisco.com',
    aliases: ['netacad.com', 'webex.com', 'umbrella.cisco.com'],
    keywords: ['cisco', 'netacad', 'webex'],
  },
  {
    name: 'Cloudflare',
    primaryDomain: 'cloudflare.com',
    aliases: ['cloudflareinsights.com'],
    keywords: ['cloudflare'],
  },
  {
    name: 'Stripe',
    primaryDomain: 'stripe.com',
    keywords: ['stripe'],
  },
  {
    name: 'Discord',
    primaryDomain: 'discord.com',
    aliases: ['discordapp.com'],
    keywords: ['discord', 'discordapp'],
  },
  {
    name: 'LinkedIn',
    primaryDomain: 'linkedin.com',
    keywords: ['linkedin'],
  },
  {
    name: 'HDFC Bank',
    primaryDomain: 'hdfcbank.com',
    keywords: ['hdfcbank'],
  },
  {
    name: 'ICICI Bank',
    primaryDomain: 'icicibank.com',
    keywords: ['icicibank'],
  },
];

// Confusable Unicode characters mapped to ASCII equivalents
const CONFUSABLE_MAP: Record<string, string> = {
  // Cyrillic
  '\u0430': 'a', // Cyrillic Small Letter A
  '\u0435': 'e', // Cyrillic Small Letter Ie
  '\u043E': 'o', // Cyrillic Small Letter O
  '\u0440': 'p', // Cyrillic Small Letter Er
  '\u0441': 'c', // Cyrillic Small Letter Es
  '\u0443': 'y', // Cyrillic Small Letter U
  '\u0445': 'x', // Cyrillic Small Letter Ha
  '\u0456': 'i', // Cyrillic Small Letter Byelorussian-Ukrainian I
  '\u0458': 'j', // Cyrillic Small Letter Je
  '\u0455': 's', // Cyrillic Small Letter Dze
  '\u0434': 'd',
  '\u0433': 'r',
  '\u043C': 'm',
  '\u043D': 'h',
  '\u0442': 't',
  // Greek
  '\u03B1': 'a', // Greek Small Letter Alpha
  '\u03BF': 'o', // Greek Small Letter Omicron
  '\u03BD': 'v', // Greek Small Letter Nu
  '\u03C1': 'p', // Greek Small Letter Rho
  '\u03C4': 't', // Greek Small Letter Tau
  '\u03B9': 'i', // Greek Small Letter Iota
  // Common visual lookalikes
  '0': 'o',
  '1': 'l',
  '5': 's',
  '8': 'b',
};

/**
 * Normalizes confusable Unicode and leetspeak characters to base Latin ASCII.
 */
export function normalizeConfusables(input: string): string {
  let result = '';
  for (let i = 0; i < input.length; i++) {
    const char = input[i];
    // Check two-char combos first (e.g. rn -> m, vv -> w)
    if (i < input.length - 1) {
      const pair = input.slice(i, i + 2);
      if (pair === 'rn') {
        result += 'm';
        i++;
        continue;
      }
      if (pair === 'vv') {
        result += 'w';
        i++;
        continue;
      }
    }
    result += CONFUSABLE_MAP[char] || char;
  }
  return result;
}

/**
 * Levenshtein distance calculation between two strings.
 */
export function levenshteinDistance(a: string, b: string): number {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;

  const row = Array.from({ length: b.length + 1 }, (_, i) => i);

  for (let i = 1; i <= a.length; i++) {
    let prev = i;
    for (let j = 1; j <= b.length; j++) {
      let val: number;
      if (a[i - 1] === b[j - 1]) {
        val = row[j - 1];
      } else {
        val = Math.min(row[j - 1] + 1, prev + 1, row[j] + 1);
      }
      row[j - 1] = prev;
      prev = val;
    }
    row[b.length] = prev;
  }

  return row[b.length];
}

/**
 * Computes normalized similarity between 0.0 and 1.0.
 */
export function computeSimilarity(a: string, b: string): number {
  const maxLen = Math.max(a.length, b.length);
  if (maxLen === 0) return 1.0;
  const dist = levenshteinDistance(a, b);
  return Math.max(0, 1 - dist / maxLen);
}

/**
 * Extracts the primary domain name label without the public suffix.
 * e.g., 'paypal.com' -> 'paypal', 'evil-paypal.co.uk' -> 'evil-paypal'
 */
export function extractMainLabel(registrableDomain: string, publicSuffix: string): string {
  if (!registrableDomain) return '';
  if (!publicSuffix) return registrableDomain;
  if (registrableDomain.endsWith('.' + publicSuffix)) {
    return registrableDomain.slice(0, -(publicSuffix.length + 1));
  }
  return registrableDomain;
}

/**
 * Checks if the given URL is an authentic domain or legitimate subdomain of a brand.
 */
export function isLegitimateBrandDomain(norm: NormalizedUrl, brand: ProtectedBrand): boolean {
  const regDomain = norm.registrableDomain.toLowerCase();
  const allowedDomains = [brand.primaryDomain, ...(brand.aliases || [])].map((d) => d.toLowerCase());
  return allowedDomains.includes(regDomain);
}

/**
 * Looks up the curated brand that owns a registrable domain, if any.
 * Used to recognise a brand's own infrastructure subdomains (e.g.
 * 'account.microsoft.com', 'login.netacad.com') so that ordinary account wording
 * in those subdomains is not graded as deception. This is scoped to the curated
 * brand table; unlisted domains get no exemption.
 */
export function findBrandByRegistrableDomain(
  registrableDomain: string,
  brands: ProtectedBrand[] = PROTECTED_BRANDS
): ProtectedBrand | null {
  if (!registrableDomain) return null;
  const lower = registrableDomain.toLowerCase();
  return (
    brands.find((brand) =>
      [brand.primaryDomain, ...(brand.aliases || [])].some((d) => d.toLowerCase() === lower)
    ) || null
  );
}

/**
 * Performs conservative lookalike domain detection.
 */
export function detectLookalike(
  norm: NormalizedUrl,
  brands: ProtectedBrand[] = PROTECTED_BRANDS
): LookalikeMatch | null {
  if (!norm.isSupported || norm.isIp || !norm.registrableDomain) {
    return null;
  }

  const registrableDomain = norm.registrableDomain.toLowerCase();
  const rawMainLabel = extractMainLabel(registrableDomain, norm.publicSuffix).toLowerCase();
  const mainLabel = toUnicodeDomain(rawMainLabel);
  const normalizedMainLabel = normalizeConfusables(mainLabel);

  // A weak match is held back so a stronger match on a later brand is not shadowed.
  let lowConfidenceMatch: LookalikeMatch | null = null;

  for (const brand of brands) {
    // 1. If it IS legitimately the brand's domain or one of its aliases, NEVER flag it!
    if (isLegitimateBrandDomain(norm, brand)) {
      continue;
    }

    // 2. Check if a high-value brand keyword is embedded in the subdomain of an unrelated domain
    // e.g. 'paypal.com.evil-server.net' or 'apple-id.verify-session.ru'
    if (norm.subdomain) {
      const subLower = norm.subdomain.toLowerCase();
      const subNormalized = normalizeConfusables(subLower);
      for (const kw of brand.keywords) {
        const confidence = gradeSubdomainMatch(subLower, kw) || gradeSubdomainMatch(subNormalized, kw);
        if (confidence) {
          const match: LookalikeMatch = {
            isMatch: true,
            brandName: brand.name,
            targetDomain: registrableDomain,
            matchedType: 'brand_in_subdomain',
            similarity: confidence === 'high' ? 0.95 : 0.4,
            evidence:
              confidence === 'high'
                ? `Brand '${brand.name}' keyword was detected in the subdomain of an unrelated domain '${registrableDomain}'.`
                : `Brand word '${brand.name}' appears inside the subdomain '${norm.subdomain}' of '${registrableDomain}', with no credential or verification wording to corroborate impersonation.`,
            confidence,
          };
          if (confidence === 'high') return match;
          if (!lowConfidenceMatch) lowConfidenceMatch = match;
        }
      }
    }

    // 3. Compare main label against brand keywords
    for (const kw of brand.keywords) {
      // Direct exact match of brand keyword combined with hyphenated deceptive prefix/suffix
      // e.g., 'paypal-security.com' or 'verify-google-account.net'
      if (mainLabel.includes(kw) && mainLabel !== kw) {
        const isHyphenCombo = mainLabel.startsWith(`${kw}-`) || mainLabel.endsWith(`-${kw}`) || mainLabel.includes(`-${kw}-`);
        if (isHyphenCombo) {
          const confidence = hasSecurityLureToken(mainLabel) ? 'high' : 'low';
          const match: LookalikeMatch = {
            isMatch: true,
            brandName: brand.name,
            targetDomain: registrableDomain,
            matchedType: 'deceptive_combo',
            similarity: confidence === 'high' ? 0.88 : 0.4,
            evidence:
              confidence === 'high'
                ? `Domain combines brand name '${brand.name}' with deceptive hyphenated affixes in '${registrableDomain}'.`
                : `Domain '${registrableDomain}' uses the brand word '${brand.name}' alongside ordinary words, with no credential or verification wording to corroborate impersonation.`,
            confidence,
          };
          if (confidence === 'high') return match;
          if (!lowConfidenceMatch) lowConfidenceMatch = match;
        }
      }

      // 4. Homoglyph / confusable detection
      if (normalizedMainLabel === kw && mainLabel !== kw) {
        return {
          isMatch: true,
          brandName: brand.name,
          targetDomain: registrableDomain,
          matchedType: 'homoglyph',
          similarity: 0.98,
          evidence: `Domain '${registrableDomain}' uses character substitutions or confusable homoglyphs to imitate '${brand.name}' (${kw}).`,
          confidence: 'high',
        };
      }

      // 5. Levenshtein edit distance similarity
      // Skip known-safe domains and ordinary English dictionary words (e.g. email.com, apply.com, phase.com)
      // to prevent false-positive typosquat alerts on real legitimate websites.
      if (kw.length >= 5 && !isKnownSafeDomain(registrableDomain) && !BENIGN_DICTIONARY_COLLISIONS.has(mainLabel)) {
        const dist = levenshteinDistance(mainLabel, kw);
        const distNorm = levenshteinDistance(normalizedMainLabel, kw);
        const bestDist = Math.min(dist, distNorm);

        // Strict criteria: edit distance of 1 for 5-7 char brands; distance <= 2 for >= 8 char brands
        const maxAllowedDist = kw.length >= 8 ? 2 : 1;

        if (bestDist > 0 && bestDist <= maxAllowedDist) {
          const sim = computeSimilarity(mainLabel, kw);
          if (sim >= 0.75) {
            return {
              isMatch: true,
              brandName: brand.name,
              targetDomain: registrableDomain,
              matchedType: 'edit_distance',
              similarity: parseFloat(sim.toFixed(2)),
              evidence: `Domain label '${mainLabel}' is visually very similar to protected brand '${brand.name}' (distance: ${bestDist}).`,
              confidence: 'high',
            };
          }
        }
      }
    }
  }

  return lowConfidenceMatch;
}
