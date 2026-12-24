// The memory tool's storage logic: named notes that stay until they are changed (no expiry). Kept free of Cloudflare
// imports so it can be tested under Node; MemoryStore (memory-store.ts) runs it inside a Durable Object, so a saved
// memory is visible to the very next read and two writers cannot interleave. Expected failures are returned, not
// thrown, because these results cross an RPC boundary.
import type { RawStorage } from "./store-core";

export const MAX_MEMORIES = 500;
export const MAX_CONTENT = 20_000; // characters

export interface Memory { name: string; description: string; content: string; created_at: string; updated_at: string }
export type MemorySummary = Omit<Memory, "content" | "created_at">;
export type WriteResult = { ok: true; memory: Memory } | { ok: false; reason: "exists" | "missing" | "full" };

const PREFIX = "mem:";

export class MemoryCore {
  constructor(private s: RawStorage, private now: () => number = Date.now) {}

  private async all(): Promise<Memory[]> {
    return [...(await this.s.list<Memory>())].filter(([k]) => k.startsWith(PREFIX)).map(([, m]) => m);
  }

  async list(): Promise<MemorySummary[]> {
    return (await this.all())
      .sort((a, b) => a.name.localeCompare(b.name))
      .map(({ name, description, updated_at }) => ({ name, description, updated_at }));
  }

  async get(name: string): Promise<Memory | null> { return (await this.s.get<Memory>(PREFIX + name)) ?? null; }

  async create(name: string, description: string, content: string): Promise<WriteResult> {
    if (await this.get(name)) return { ok: false, reason: "exists" };
    if ((await this.all()).length >= MAX_MEMORIES) return { ok: false, reason: "full" };
    const at = new Date(this.now()).toISOString();
    return this.write({ name, description, content, created_at: at, updated_at: at });
  }

  // Fields left out keep their current value.
  async update(name: string, change: { description?: string; content?: string }): Promise<WriteResult> {
    const cur = await this.get(name);
    if (!cur) return { ok: false, reason: "missing" };
    return this.write({
      ...cur,
      description: change.description ?? cur.description,
      content: change.content ?? cur.content,
      updated_at: new Date(this.now()).toISOString(),
    });
  }

  private async write(memory: Memory): Promise<WriteResult> {
    await this.s.put(PREFIX + memory.name, memory);
    return { ok: true, memory };
  }
}
