/**
 * Curated Known-Legitimate Domains & Benign Collision Safeguards
 *
 * Used strictly to prevent false positives on well-known, high-traffic legitimate
 * websites and common English dictionary words.
 *
 * IMPORTANT: Matching this list NEVER disables unambiguous attack detectors such as
 * `@` userinfo deception (CREDENTIALS_IN_URL), confirmed threat-feed hits
 * (LOCAL_THREAT_FEED_MATCH / EXTERNAL_SAFE_BROWSING_MATCH), external open-redirect
 * parameters, or cross-origin credential submission to unrecognized hosts.
 */

export const KNOWN_SAFE_DOMAINS = new Set<string>([
  // Search, AI & Knowledge
  'google.com',
  'google.co.in',
  'google.co.uk',
  'google.ca',
  'google.de',
  'google.fr',
  'google.co.jp',
  'google.com.au',
  'youtube.com',
  'youtu.be',
  'gmail.com',
  'bing.com',
  'duckduckgo.com',
  'yahoo.com',
  'wikipedia.org',
  'wikimedia.org',
  'wikidata.org',
  'openai.com',
  'chatgpt.com',
  'anthropic.com',
  'claude.ai',
  'perplexity.ai',
  'huggingface.co',
  'kaggle.com',
  'arxiv.org',
  'medium.com',
  'substack.com',
  'quora.com',

  // Developer, Cloud & Infrastructure
  'github.com',
  'github.io',
  'githubusercontent.com',
  'gitlab.com',
  'bitbucket.org',
  'stackoverflow.com',
  'serverfault.com',
  'superuser.com',
  'npmjs.com',
  'pypi.org',
  'crates.io',
  'docker.com',
  'kubernetes.io',
  'cloudflare.com',
  'cloudflareinsights.com',
  'vercel.com',
  'vercel.app',
  'netlify.com',
  'heroku.com',
  'digitalocean.com',
  'linode.com',
  'render.com',
  'railway.app',
  'supabase.com',
  'firebase.google.com',
  'mozilla.org',
  'w3.org',
  'ietf.org',
  'apache.org',
  'python.org',
  'nodejs.org',
  'typescriptlang.org',
  'reactjs.org',
  'react.dev',
  'vite.dev',
  'playwright.dev',

  // Big Tech, Productivity & Collaboration
  'microsoft.com',
  'microsoft.co.uk',
  'microsoftonline.com',
  'live.com',
  'outlook.com',
  'office.com',
  'office365.com',
  'azure.com',
  'onedrive.com',
  'skype.com',
  'visualstudio.com',
  'apple.com',
  'apple.co.uk',
  'icloud.com',
  'adobe.com',
  'figma.com',
  'canva.com',
  'notion.so',
  'notion.site',
  'slack.com',
  'discord.com',
  'discordapp.com',
  'zoom.us',
  'atlassian.com',
  'atlassian.net',
  'trello.com',
  'asana.com',
  'linear.app',
  'dropbox.com',
  'box.com',
  'salesforce.com',
  'hubspot.com',
  'zendesk.com',
  'intercom.com',
  'intercom.io',
  'cisco.com',
  'netacad.com',
  'webex.com',

  // Social, Media & Gaming
  'facebook.com',
  'meta.com',
  'instagram.com',
  'whatsapp.com',
  'messenger.com',
  'threads.net',
  'twitter.com',
  'x.com',
  'linkedin.com',
  'reddit.com',
  'pinterest.com',
  'tiktok.com',
  'snapchat.com',
  'twitch.tv',
  'netflix.com',
  'spotify.com',
  'primevideo.com',
  'hotstar.com',
  'jiocinema.com',
  'steampowered.com',
  'steamcommunity.com',
  'epicgames.com',
  'roblox.com',

  // E-Commerce, Payments & Banking
  'amazon.com',
  'amazon.in',
  'amazon.co.uk',
  'amazon.de',
  'amazon.fr',
  'amazon.es',
  'amazon.it',
  'amazon.ca',
  'amazon.co.jp',
  'amazon.com.au',
  'flipkart.com',
  'ebay.com',
  'shopify.com',
  'etsy.com',
  'walmart.com',
  'paypal.com',
  'paypal.co.uk',
  'paypal.me',
  'stripe.com',
  'razorpay.com',
  'wise.com',
  'chase.com',
  'bankofamerica.com',
  'wellsfargo.com',
  'citibank.com',
  'citi.com',
  'americanexpress.com',
  'capitalone.com',
  'hdfcbank.com',
  'icicibank.com',
  'sbi.co.in',
  'onlinesbi.sbi',
  'axisbank.com',
  'kotak.com',
  'paytm.com',
  'phonepe.com',
  'coinbase.com',
  'binance.com',
  'kraken.com',

  // Education, Government & Security
  'mit.edu',
  'stanford.edu',
  'harvard.edu',
  'coursera.org',
  'edx.org',
  'udemy.com',
  'khanacademy.org',
  'geeksforgeeks.org',
  'leetcode.com',
  'hackerrank.com',
  'gov.in',
  'nic.in',
  'india.gov.in',
  'uidai.gov.in',
  'usa.gov',
  'irs.gov',
  'gov.uk',
  'nih.gov',
  'nasa.gov',
  'virustotal.com',
  'haveibeenpwned.com',
  'abuse.ch',
  'letsencrypt.org',

  // Common ordinary non-brand domains that collide with short brand keywords
  'email.com',
  'apply.com',
  'ample.com',
  'phase.com',
  'disco.com',
  'sofa.com',
  'boba.com',
  'nova.com',
]);

/**
 * Common English words / generic labels that are Levenshtein distance 1 away from
 * short protected brand keywords (e.g. 'gmail' -> 'email', 'apple' -> 'apply'/'ample',
 * 'chase' -> 'phase', 'cisco' -> 'disco', 'bofa' -> 'sofa'/'boba'/'nova').
 * Without this guard, legitimate businesses on ordinary English words are flagged as typosquats.
 */
export const BENIGN_DICTIONARY_COLLISIONS = new Set<string>([
  'email',
  'apply',
  'ample',
  'amble',
  'phase',
  'shape',
  'share',
  'chime',
  'chase',
  'chaste',
  'disco',
  'sisco',
  'fisco',
  'sofa',
  'boba',
  'bora',
  'bota',
  'nova',
  'bof',
  'azura',
  'azure',
  'stream',
  'steam',
  'dream',
  'cream',
  'maple',
  'table',
  'cable',
  'scale',
]);

/**
 * Checks whether a registrable domain is in the curated known-safe domains set.
 */
export function isKnownSafeDomain(registrableDomain: string): boolean {
  if (!registrableDomain) return false;
  return KNOWN_SAFE_DOMAINS.has(registrableDomain.toLowerCase());
}

/**
 * Checks whether a hostname is a private/local network address (loopback, RFC 1918 LAN,
 * link-local, or mDNS/local intranet suffix like .local / .lan / .home / .internal).
 */
export function isPrivateNetworkHostname(hostname: string): boolean {
  const host = (hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return false;

  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.lan') ||
    host.endsWith('.home') ||
    host.endsWith('.internal') ||
    host.endsWith('.home.arpa') ||
    host === '::1' ||
    host === '0:0:0:0:0:0:0:1' ||
    host.startsWith('fe80:') ||
    host.startsWith('fc00:') ||
    host.startsWith('fd')
  ) {
    return true;
  }

  // IPv4 RFC 1918 / loopback / link-local
  const parts = host.split('.');
  if (parts.length === 4 && parts.every((p) => /^\d+$/.test(p))) {
    const nums = parts.map((p) => parseInt(p, 10));
    if (nums[0] === 127) return true;
    if (nums[0] === 10) return true;
    if (nums[0] === 172 && nums[1] >= 16 && nums[1] <= 31) return true;
    if (nums[0] === 192 && nums[1] === 168) return true;
    if (nums[0] === 169 && nums[1] === 254) return true;
    if (nums[0] === 0) return true;
  }

  return false;
}
