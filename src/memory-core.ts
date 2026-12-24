// The memory tool's storage logic: named notes that stay until they are changed (no expiry). Kept free of Cloudflare
// imports so it can be tested under Node; MemoryStore (memory-store.ts) runs it inside a Durable Object, so a saved
// memory is visible to the very next read and two writers cannot interleave. Expected failures are returned, not
// thrown, because these results cross an RPC boundary.
import type { RawStorage } from "./store-core";

export const MAX_MEMORIES = 500;
export const MAX_CONTENT = 20_000; // characters
export const DEFAULT_PROJECT = "general";

export interface Memory { project: string; name: string; description: string; content: string; created_at: string; updated_at: string }
export type MemorySummary = Omit<Memory, "content" | "created_at">;
export type WriteResult = { ok: true; memory: Memory } | { ok: false; reason: "exists" | "missing" | "full" };

const PREFIX = "mem:";
// Names are unique within a project. The default project's keys have no project part, and records saved before projects
// existed have no project field, so those old memories are simply in the default project.
const keyOf = (project: string, name: string) => PREFIX + (project === DEFAULT_PROJECT ? name : `${project}/${name}`);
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
      .map(({ project, name, description, updated_at }) => ({ project, name, description, updated_at }));
  }

  async get(project: string, name: string): Promise<Memory | null> {
    const m = await this.s.get<Memory>(keyOf(project, name));
    return m ? withProject(m) : null;
  }

  // The projects that have a memory with this name.
  async projectsWith(name: string): Promise<string[]> { return (await this.all()).filter((m) => m.name === name).map((m) => m.project).sort(); }

  async create(project: string, name: string, description: string, content: string): Promise<WriteResult> {
    if (await this.get(project, name)) return { ok: false, reason: "exists" };
    if ((await this.all()).length >= MAX_MEMORIES) return { ok: false, reason: "full" };
    const at = new Date(this.now()).toISOString();
    return this.write({ project, name, description, content, created_at: at, updated_at: at });
  }

  // Fields left out keep their current value.
  async update(project: string, name: string, change: { description?: string; content?: string }): Promise<WriteResult> {
    const cur = await this.get(project, name);
    if (!cur) return { ok: false, reason: "missing" };
    return this.write({
      ...cur,
      description: change.description ?? cur.description,
      content: change.content ?? cur.content,
      updated_at: new Date(this.now()).toISOString(),
    });
  }

  private async write(memory: Memory): Promise<WriteResult> {
    await this.s.put(keyOf(memory.project, memory.name), memory);
    return { ok: true, memory };
  }
}
