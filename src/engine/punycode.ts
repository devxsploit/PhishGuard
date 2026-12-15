/**
 * Lightweight, RFC 3492 compliant Punycode decoder for browser and node environments.
 * Converts internationalized domain names from ASCII-compatible encoding (xn--) to Unicode.
 */

const BASE = 36;
const TMIN = 1;
const TMAX = 26;
const SKEW = 38;
const DAMP = 700;
const INITIAL_BIAS = 72;
const INITIAL_N = 128;
const DELIMITER = '-';

function adapt(delta: number, numpoints: number, firsttime: boolean): number {
  let k = 0;
  let d = firsttime ? Math.floor(delta / DAMP) : delta >> 1;
  d += Math.floor(d / numpoints);

  while (d > Math.floor(((BASE - TMIN) * TMAX) / 2)) {
    d = Math.floor(d / (BASE - TMIN));
    k += BASE;
  }
  return k + Math.floor(((BASE - TMIN + 1) * d) / (d + SKEW));
}

function decodeDigit(cp: number): number {
  if (cp >= 48 && cp <= 57) return cp - 48 + 26; // 0-9
  if (cp >= 65 && cp <= 90) return cp - 65; // A-Z
  if (cp >= 97 && cp <= 122) return cp - 97; // a-z
  return BASE;
}

export function decodePunycodePart(input: string): string {
  const output: number[] = [];
  const delimIdx = input.lastIndexOf(DELIMITER);

  let b = 0;
  if (delimIdx > 0) {
    b = delimIdx;
    for (let i = 0; i < b; i++) {
      output.push(input.charCodeAt(i));
    }
  }

  let n = INITIAL_N;
  let i = 0;
  let bias = INITIAL_BIAS;
  let inIdx = delimIdx > 0 ? delimIdx + 1 : 0;

  while (inIdx < input.length) {
    const oldi = i;
    let w = 1;
    let k = BASE;

    while (true) {
      if (inIdx >= input.length) {
        return input; // Invalid input, return as is
      }
      const digit = decodeDigit(input.charCodeAt(inIdx++));
      if (digit >= BASE) {
        return input;
      }
      i += digit * w;
      const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
      if (digit < t) break;
      w *= BASE - t;
      k += BASE;
    }

    bias = adapt(i - oldi, output.length + 1, oldi === 0);
    n += Math.floor(i / (output.length + 1));
    if (n > 0x10ffff) {
      return input; // Guard against malformed out-of-range code points
    }
    i %= output.length + 1;
    output.splice(i, 0, n);
    i++;
  }

  try {
    return String.fromCodePoint(...output);
  } catch {
    return input;
  }
}

/**
 * Converts a punycode-encoded hostname into its Unicode equivalent.
 * e.g., 'xn--pypal-4ve.com' -> 'pаypal.com'
 */
export function toUnicodeDomain(domain: string): string {
  return domain
    .split('.')
    .map((part) => (part.toLowerCase().startsWith('xn--') ? decodePunycodePart(part.slice(4)) : part))
    .join('.');
}
