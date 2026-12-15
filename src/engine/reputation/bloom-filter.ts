/**
 * Deterministic, zero-dependency Bloom Filter and SHA-256 Hash-Prefix utilities
 * for O(1) privacy-preserving local threat lookups and k-anonymity cloud checks.
 */

export class BloomFilter {
  private readonly bitArray: Uint8Array;
  private readonly bitSize: number;
  private readonly hashCount: number;

  constructor(bitSize: number = 4096, hashCount: number = 4) {
    this.bitSize = Math.max(64, bitSize);
    this.hashCount = Math.max(2, Math.min(8, hashCount));
    this.bitArray = new Uint8Array(Math.ceil(this.bitSize / 8));
  }

  /** FNV-1a 32-bit hash */
  private fnv1a(value: string): number {
    let hash = 0x811c9dc5;
    for (let i = 0; i < value.length; i++) {
      hash ^= value.charCodeAt(i);
      hash = Math.imul(hash, 0x01000193);
    }
    return hash >>> 0;
  }

  /** Secondary DJB2-xor 32-bit hash for Kirsch-Mitzenmacher double hashing */
  private djb2(value: string): number {
    let hash = 5381;
    for (let i = 0; i < value.length; i++) {
      hash = ((hash << 5) + hash) ^ value.charCodeAt(i);
    }
    return (hash >>> 0) || 1;
  }

  private getIndices(item: string): number[] {
    const normalized = item.toLowerCase().trim();
    const h1 = this.fnv1a(normalized);
    const h2 = this.djb2(normalized);
    const indices: number[] = [];
    for (let i = 0; i < this.hashCount; i++) {
      const combined = (h1 + Math.imul(i, h2)) >>> 0;
      indices.push(combined % this.bitSize);
    }
    return indices;
  }

  add(item: string): void {
    if (!item) return;
    for (const bitIndex of this.getIndices(item)) {
      this.bitArray[bitIndex >> 3] |= 1 << (bitIndex & 7);
    }
  }

  mightContain(item: string): boolean {
    if (!item) return false;
    for (const bitIndex of this.getIndices(item)) {
      if ((this.bitArray[bitIndex >> 3] & (1 << (bitIndex & 7))) === 0) {
        return false;
      }
    }
    return true;
  }
}

/**
 * Computes a lowercase SHA-256 hex digest (or k-anonymity prefix) using Web Crypto.
 * Falls back gracefully if SubtleCrypto is unavailable in constrained test runners.
 */
export async function sha256HexPrefix(input: string, prefixLength: number = 8): Promise<string | null> {
  if (!input || typeof globalThis.crypto?.subtle?.digest !== 'function') {
    return null;
  }
  const encoded = new TextEncoder().encode(input);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', encoded);
  const bytes = new Uint8Array(digest);
  const hex = Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return hex.slice(0, Math.max(4, Math.min(64, prefixLength)));
}
