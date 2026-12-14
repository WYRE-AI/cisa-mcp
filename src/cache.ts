/**
 * In-memory caches: document LRU with TTL + negative (404) TTL,
 * and a simple concurrency limiter for batch fetches.
 */

export interface LruEntry<T> {
  value: T;
  expiresAt: number;
  negative: boolean;
}

export class TtlLruCache<T> {
  private readonly map = new Map<string, LruEntry<T>>();
  hits = 0;
  misses = 0;
  negativeHits = 0;

  constructor(
    private readonly maxEntries: number,
    private readonly ttlMs: number,
    private readonly negativeTtlMs: number
  ) {}

  get(key: string): { hit: true; value: T | undefined; negative: boolean } | { hit: false } {
    const entry = this.map.get(key);
    if (!entry) {
      this.misses += 1;
      return { hit: false };
    }
    if (Date.now() > entry.expiresAt) {
      this.map.delete(key);
      this.misses += 1;
      return { hit: false };
    }
    // refresh LRU order
    this.map.delete(key);
    this.map.set(key, entry);
    if (entry.negative) {
      this.negativeHits += 1;
      return { hit: true, value: undefined, negative: true };
    }
    this.hits += 1;
    return { hit: true, value: entry.value, negative: false };
  }

  set(key: string, value: T): void {
    this.map.delete(key);
    this.map.set(key, { value, expiresAt: Date.now() + this.ttlMs, negative: false });
    this.evict();
  }

  setNegative(key: string): void {
    this.map.delete(key);
    this.map.set(key, {
      value: undefined as unknown as T,
      expiresAt: Date.now() + this.negativeTtlMs,
      negative: true,
    });
    this.evict();
  }

  clear(): void {
    this.map.clear();
  }

  get size(): number {
    return this.map.size;
  }

  stats() {
    return {
      size: this.map.size,
      hits: this.hits,
      misses: this.misses,
      negativeHits: this.negativeHits,
    };
  }

  private evict(): void {
    while (this.map.size > this.maxEntries) {
      const oldest = this.map.keys().next().value;
      if (oldest === undefined) break;
      this.map.delete(oldest);
    }
  }
}

/** Limit concurrent async work (e.g. SSVC batch fetches). */
export function createConcurrencyLimiter(limit: number) {
  let active = 0;
  const queue: Array<() => void> = [];

  const pump = () => {
    while (active < limit && queue.length > 0) {
      const next = queue.shift();
      if (!next) break;
      active += 1;
      next();
    }
  };

  return async function runLimited<T>(fn: () => Promise<T>): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      const start = () => {
        fn().then(resolve, reject).finally(() => {
          active -= 1;
          pump();
        });
      };
      queue.push(start);
      pump();
    });
  };
}
