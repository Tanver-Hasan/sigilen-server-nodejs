export interface ReplayCache {
  /** Returns false when the key was already stored (a replay). */
  checkAndStore(key: string, expiresAtSec: number): Promise<boolean> | boolean;
}

/** Bounded in-memory cache; entries purge lazily and on insert. Per isolate on Workers. */
export class InMemoryReplayCache implements ReplayCache {
  private readonly entries = new Map<string, number>();
  private readonly maxSize: number;

  constructor(maxSize = 10_000) {
    this.maxSize = maxSize;
  }

  checkAndStore(key: string, expiresAtSec: number): boolean {
    const now = Date.now() / 1000;
    // Expiries are ~monotonic (iat + a constant window) in insertion order, so
    // expired entries cluster at the front — stop at the first live one.
    for (const [k, exp] of this.entries) {
      if (exp > now) break;
      this.entries.delete(k);
    }
    const existing = this.entries.get(key);
    if (existing !== undefined) {
      if (existing > now) return false;
      this.entries.delete(key);
    }
    if (this.entries.size >= this.maxSize) {
      const oldest = this.entries.keys().next();
      if (!oldest.done) this.entries.delete(oldest.value);
    }
    this.entries.set(key, expiresAtSec);
    return true;
  }
}
