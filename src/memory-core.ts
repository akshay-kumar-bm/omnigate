// The memory tool's storage logic: named items (notes, skills, documents) that stay until they are changed (no expiry).
// Kept free of Cloudflare imports so it can be tested under Node; MemoryStore (memory-store.ts) runs it inside a Durable
// Object, so a saved item is visible to the very next read and two writers cannot interleave. Expected failures are
// returned, not thrown, because these results cross an RPC boundary.
import type { RawStorage } from "./store-core";

export const MAX_MEMORIES = 500;
export const MAX_CONTENT = 200_000; // characters, about 30,000 words; a Durable Object value may be 2 MB
export const DEFAULT_PROJECT = "general";
export const TYPES = ["note", "skill", "document"] as const;
export type MemoryType = (typeof TYPES)[number];

export interface StoredFile { key: string; name: string; content_type: string; bytes: number }
export interface MemorySummary { project: string; type: MemoryType; name: string; description: string; links: string[]; file?: StoredFile; updated_at: string }
export interface Memory extends MemorySummary { content: string; created_at: string }
export interface MemoryChange { type?: MemoryType; description?: string; content?: string; file?: StoredFile }
export interface Link { project: string; name: string; description: string }
export type WriteResult = { ok: true; memory: MemorySummary } | { ok: false; reason: "exists" | "missing" | "full" };

// What is kept under mem:<key>. The text is separate (text:<key>) so that listing does not load every document; records
// saved before types existed still hold their text here and have no project, type or links.
type Meta = MemorySummary & { created_at: string; content?: string };
const META = "mem:";
const TEXT = "text:";
// Names are unique within a project. The default project's keys have no project part.
const idOf = (project: string, name: string) => (project === DEFAULT_PROJECT ? name : `${project}/${name}`);
const upgrade = (m: Meta): Meta => ({ ...m, project: m.project ?? DEFAULT_PROJECT, type: m.type ?? "note", links: m.links ?? linksIn(m.content ?? "") });
const summary = ({ content, created_at, ...rest }: Meta): MemorySummary => rest;

// [[name]] (same project first) or [[project/name]], each once, in order.
export function linksIn(content: string): string[] {
  return [...new Set([...content.matchAll(/\[\[((?:[a-z0-9][a-z0-9_-]{0,63}\/)?[a-z0-9][a-z0-9_-]{0,63})\]\]/g)].map((m) => m[1]))];
}

// The item a link in `from` points to, or undefined if there is none (or a bare name fits several other projects).
export function resolveLink<T extends { project: string; name: string }>(items: T[], from: string, link: string): T | undefined {
  const [name, project] = link.split("/").reverse();
  const named = items.filter((m) => m.name === name);
  if (project) return named.find((m) => m.project === project);
  return named.find((m) => m.project === from) ?? (named.length === 1 ? named[0] : undefined);
}

export class MemoryCore {
  constructor(private s: RawStorage, private now: () => number = Date.now) {}

  private async all(): Promise<Meta[]> {
    return [...(await this.s.list<Meta>({ prefix: META }))].filter(([k]) => k.startsWith(META)).map(([, m]) => upgrade(m))
      .sort((a, b) => a.project.localeCompare(b.project) || a.name.localeCompare(b.name));
  }

  private async meta(project: string, name: string): Promise<Meta | null> {
    const m = await this.s.get<Meta>(META + idOf(project, name));
    return m ? upgrade(m) : null;
  }

  private async text(m: Meta): Promise<string> { return m.content ?? (await this.s.get<string>(TEXT + idOf(m.project, m.name))) ?? ""; }

  async list(project?: string, type?: MemoryType): Promise<MemorySummary[]> {
    return (await this.all()).filter((m) => (project === undefined || m.project === project) && (type === undefined || m.type === type)).map(summary);
  }

  // One item in full, with the items it links to, the links that lead nowhere, and the items that link to it.
  async get(project: string, name: string): Promise<(Memory & { links_to: Link[]; broken_links: string[]; linked_from: Link[] }) | null> {
    const m = await this.meta(project, name);
    if (!m) return null;
    const all = await this.all();
    const short = (x: Meta): Link => ({ project: x.project, name: x.name, description: x.description });
    const targets = m.links.map((l) => ({ l, to: resolveLink(all, project, l) }));
    return {
      ...m, content: await this.text(m),
      links_to: targets.flatMap((t) => (t.to ? [short(t.to)] : [])),
      broken_links: targets.filter((t) => !t.to).map((t) => t.l),
      linked_from: all.filter((x) => !(x.project === project && x.name === name) && x.links.some((l) => {
        const to = resolveLink(all, x.project, l);
        return to?.project === project && to.name === name;
      })).map(short),
    };
  }

  // The projects that have an item with this name.
  async projectsWith(name: string): Promise<string[]> { return (await this.all()).filter((m) => m.name === name).map((m) => m.project); }

  // Items that contain every word, best first (a word in the name counts most, then description or file name, then text).
  async search(query: string, project?: string, type?: MemoryType): Promise<(MemorySummary & { excerpt: string })[]> {
    const words = [...new Set(query.toLowerCase().split(/\s+/).filter(Boolean))];
    const hits: { score: number; item: MemorySummary & { excerpt: string } }[] = [];
    for (const m of await this.all()) {
      if ((project !== undefined && m.project !== project) || (type !== undefined && m.type !== type)) continue;
      const content = await this.text(m);
      const name = `${m.project}/${m.name}`.toLowerCase(), about = `${m.description} ${m.file?.name ?? ""}`.toLowerCase(), body = content.toLowerCase();
      const scores = words.map((w) => (name.includes(w) ? 3 : about.includes(w) ? 2 : body.includes(w) ? 1 : 0));
      if (!words.length || scores.includes(0)) continue;
      const at = Math.max(0, Math.min(...words.map((w) => body.indexOf(w)).filter((i) => i >= 0), content.length) - 60);
      const found = words.some((w) => body.includes(w));
      hits.push({ score: scores.reduce((a: number, b) => a + b, 0), item: { ...summary(m), excerpt: found ? content.slice(at, at + 200).replace(/\s+/g, " ").trim() : "" } });
    }
    return hits.sort((a, b) => b.score - a.score).slice(0, 20).map((h) => h.item);
  }

  async create(project: string, name: string, item: MemoryChange & { description: string }): Promise<WriteResult> {
    if (await this.meta(project, name)) return { ok: false, reason: "exists" };
    if ((await this.all()).length >= MAX_MEMORIES) return { ok: false, reason: "full" };
    const at = new Date(this.now()).toISOString();
    return this.write({ project, type: item.type ?? "note", name, description: item.description, links: [], file: item.file, created_at: at, updated_at: at }, item.content ?? "");
  }

  // Fields left out keep their current value.
  async update(project: string, name: string, change: MemoryChange): Promise<WriteResult> {
    const cur = await this.meta(project, name);
    if (!cur) return { ok: false, reason: "missing" };
    return this.write({
      ...cur,
      type: change.type ?? cur.type,
      description: change.description ?? cur.description,
      file: change.file ?? cur.file,
      updated_at: new Date(this.now()).toISOString(),
    }, change.content ?? (await this.text(cur)));
  }

  private async write({ content: _, ...m }: Meta, content: string): Promise<WriteResult> {
    const meta: Meta = { ...m, links: linksIn(content) };
    // Not awaited one by one: a Durable Object commits writes issued together as one.
    await Promise.all([this.s.put(TEXT + idOf(m.project, m.name), content), this.s.put(META + idOf(m.project, m.name), meta)]);
    return { ok: true, memory: summary(meta) };
  }
}
