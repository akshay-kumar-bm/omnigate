// The memory tool's storage logic: named notes that stay until they are changed (no expiry). Kept free of Cloudflare
// imports so it can be tested under Node; MemoryStore (memory-store.ts) runs it inside a Durable Object, so a saved
// memory is visible to the very next read and two writers cannot interleave. Expected failures are returned, not
// thrown, because these results cross an RPC boundary.
import type { RawStorage } from "./store-core";

export const MAX_MEMORIES = 500;
export const MAX_CONTENT = 20_000; // characters
export const DEFAULT_PROJECT = "general";

export const MEMORY_TYPES = ["note", "skill", "document"] as const;
const MOVE_BATCH = 10;          // copied to Notion per tool call, to stay under the free plan's 50 outbound requests
const MOVE_LEASE_MS = 120_000;  // how long one call may hold the copying job before another may take over

export interface Memory { project: string; name: string; type?: string; description: string; content: string; created_at: string; updated_at: string; url?: string; truncated?: boolean }
export type MemorySummary = Omit<Memory, "content" | "created_at" | "truncated">;
export type WriteResult = { ok: true; memory: Memory } | { ok: false; reason: "exists" | "missing" | "full" };
// What the copy to Notion needs from the old store (also satisfied by the Durable Object's stub).
export interface StoredMemory {
  claimForMove(): Promise<{ batch: Memory[]; left: number }>;
  markMoved(project: string, name: string): Promise<void>;
  releaseMove(): Promise<void>;
}

const PREFIX = "mem:";
// Names are unique within a project. The default project's keys have no project part, and records saved before projects
// existed have no project field, so those old memories are simply in the default project.
const keyOf = (project: string, name: string) => PREFIX + (project === DEFAULT_PROJECT ? name : `${project}/${name}`);
const movedKey = (project: string, name: string) => `moved:${keyOf(project, name)}`;
const LEASE = "move-lease";
const withProject = (m: Memory): Memory => ({ ...m, project: m.project ?? DEFAULT_PROJECT });

export class MemoryCore {
  constructor(private s: RawStorage, private now: () => number = Date.now) {}

  private async all(): Promise<Memory[]> {
    return [...(await this.s.list<Memory>())].filter(([k]) => k.startsWith(PREFIX)).map(([, m]) => withProject(m));
  }

  // All memories, or one project's.
  async list(project?: string): Promise<MemorySummary[]> {
    return (await this.all())
      .filter((m) => project === undefined || m.project === project)
      .sort((a, b) => a.project.localeCompare(b.project) || a.name.localeCompare(b.name))
      .map(({ project, name, type, description, updated_at }) => ({ project, name, ...(type ? { type } : {}), description, updated_at }));
  }

  async get(project: string, name: string): Promise<Memory | null> {
    const m = await this.s.get<Memory>(keyOf(project, name));
    return m ? withProject(m) : null;
  }

  // The projects that have a memory with this name.
  async projectsWith(name: string): Promise<string[]> { return (await this.all()).filter((m) => m.name === name).map((m) => m.project).sort(); }

  async create(project: string, name: string, description: string, content: string, type?: string): Promise<WriteResult> {
    if (await this.get(project, name)) return { ok: false, reason: "exists" };
    if ((await this.all()).length >= MAX_MEMORIES) return { ok: false, reason: "full" };
    const at = new Date(this.now()).toISOString();
    return this.write({ project, name, ...(type ? { type } : {}), description, content, created_at: at, updated_at: at });
  }

  // Fields left out keep their current value.
  async update(project: string, name: string, change: { description?: string; content?: string; type?: string }): Promise<WriteResult> {
    const cur = await this.get(project, name);
    if (!cur) return { ok: false, reason: "missing" };
    return this.write({
      ...cur,
      description: change.description ?? cur.description,
      content: change.content ?? cur.content,
      ...(change.type ? { type: change.type } : {}),
      updated_at: new Date(this.now()).toISOString(),
    });
  }

  // The next memories to copy to Notion. Only one caller at a time gets any, so two calls cannot copy the same memory
  // twice; a caller that dies loses its claim after MOVE_LEASE_MS. `left` counts what is not copied after this batch.
  async claimForMove(): Promise<{ batch: Memory[]; left: number }> {
    const pending: Memory[] = [];
    for (const m of await this.all()) if (!(await this.s.get(movedKey(m.project, m.name)))) pending.push(m);
    const lease = await this.s.get<number>(LEASE);
    if (!pending.length || (lease && lease > this.now())) return { batch: [], left: pending.length };
    await this.s.put(LEASE, this.now() + MOVE_LEASE_MS);
    return { batch: pending.slice(0, MOVE_BATCH), left: Math.max(0, pending.length - MOVE_BATCH) };
  }
  async markMoved(project: string, name: string): Promise<void> { await this.s.put(movedKey(project, name), true); }
  async releaseMove(): Promise<void> { await this.s.delete(LEASE); }

  private async write(memory: Memory): Promise<WriteResult> {
    await this.s.put(keyOf(memory.project, memory.name), memory);
    return { ok: true, memory };
  }
}
