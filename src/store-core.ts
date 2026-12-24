// Tiny key-value store with expiry, used by the approval flow. Kept free of Cloudflare imports so it can be tested
// under Node; ApprovalStore (approval-store.ts) runs it inside a Durable Object, which is strongly consistent:
// a write is visible to every later read anywhere, unlike Workers KV (visible elsewhere only after up to a minute).
export interface RawStorage {
  get<T>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<unknown>;
  list<T>(options?: { prefix?: string }): Promise<Map<string, T>>;
}
interface Entry { v: string; x: number }

export class StoreCore {
  // Callers waiting for a key to change (waitChange). In-memory: one instance holds every key, so every write passes here.
  private waiters = new Map<string, Set<() => void>>();
  constructor(private s: RawStorage, private now: () => number = Date.now) {}

  private notify(key: string) {
    const w = this.waiters.get(key);
    if (!w) return;
    this.waiters.delete(key);
    for (const wake of w) wake();
  }

  async get(key: string): Promise<string | null> {
    const e = await this.s.get<Entry>(key);
    if (!e) return null;
    if (e.x <= this.now()) { await this.s.delete(key); return null; }
    return e.v;
  }
  async put(key: string, value: string, ttlSeconds: number): Promise<void> {
    await this.s.put(key, { v: value, x: this.now() + ttlSeconds * 1000 } satisfies Entry);
    this.notify(key);
  }
  async delete(key: string): Promise<void> { await this.s.delete(key); this.notify(key); }

  // Writes only if the current value is still `expected` (no other write in between: inside a Durable Object the
  // get and put of one call are not interleaved with other calls). Returns whether it wrote.
  async swap(key: string, expected: string, value: string, ttlSeconds: number): Promise<boolean> {
    if ((await this.get(key)) !== expected) return false;
    await this.put(key, value, ttlSeconds);
    return true;
  }

  // Waits until the key's value differs from `prev` (written, deleted or expired) or `ms` pass, then returns the
  // current value. Used to hold a tool call open while the human decides in Slack: one call to the store, no polling.
  async waitChange(key: string, prev: string | null, ms: number): Promise<string | null> {
    const deadline = this.now() + Math.max(0, ms);
    for (;;) {
      const cur = await this.get(key);
      const left = deadline - this.now();
      if (cur !== prev || left <= 0) return cur;
      await new Promise<void>((resolve) => {
        const set = this.waiters.get(key) ?? new Set<() => void>();
        const wake = () => { clearTimeout(timer); set.delete(wake); if (!set.size && this.waiters.get(key) === set) this.waiters.delete(key); resolve(); };
        // Wake at least every 5 s to notice expiry, and at the deadline.
        const timer = setTimeout(wake, Math.min(left, 5000));
        set.add(wake);
        this.waiters.set(key, set);
      });
    }
  }

  // Drops expired entries; returns how many entries remain.
  async sweep(): Promise<number> {
    let left = 0;
    for (const [k, e] of await this.s.list<Entry>()) {
      if (e.x <= this.now()) await this.s.delete(k); else left++;
    }
    return left;
  }
}
