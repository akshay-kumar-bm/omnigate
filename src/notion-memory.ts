// The memory tool's Notion storage: one page per memory in the owner's Notion database, so they can read and edit the
// same memories in the browser. Offers the same calls as MemoryCore. Every request goes through callApi with the Notion
// secret, so the secret's hosts line, redaction and approval policy apply as they do to api_request.
//
// The database needs these properties: Name (title), Type, Project (both select) and Description (text).
import { callApi, withSecretCache, type ApiCallArgs, type ApiCallEnv } from "./api-call";
import { approvalNeed } from "./policy";
import type { Memory, MemorySummary, StoredMemory, WriteResult } from "./memory-core";

const API = "https://api.notion.com/v1";
const VERSION = "2026-03-11"; // the 2026-12-01 query leaves out every property but the title
const MAX_LIST_PAGES = 10;    // 100 memories each; the free plan allows 50 outbound requests per call

interface Page extends MemorySummary { id: string; url: string; created_at: string }

// People type titles and projects freely in Notion, so "GitHub accounts" and github-accounts are the same name.
export const slug = (s: string) => s.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, "-").replace(/^-+|-+$/g, "") || s.trim();

const plain = (rich: any): string => (Array.isArray(rich) ? rich.map((t) => t?.plain_text ?? "").join("") : "");
const text = (content: string) => [{ type: "text", text: { content } }];
const capital = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

function toPage(p: any): Page {
  const props = p.properties ?? {};
  return {
    id: p.id, url: p.url,
    name: plain(props.Name?.title), project: props.Project?.select?.name ?? "General",
    type: props.Type?.select?.name?.toLowerCase(), description: plain(props.Description?.rich_text),
    created_at: p.created_time, updated_at: p.last_edited_time,
  };
}

// Text that a full replacement would damage: files stored in Notion come back as links that expire.
const EMBEDS = /!\[[^\]]*\]\(|<(file|pdf|image|video|audio|page|database|synced-block|custom-block)\b/i;

export class NotionMemory {
  private env: ApiCallEnv;
  private pages?: Promise<Page[]>;

  constructor(env: ApiCallEnv, private source: string, private secret = "NOTION_TOKEN") { this.env = withSecretCache(env); }

  private async call(method: "GET" | "POST" | "PATCH", path: string, body?: unknown): Promise<any> {
    const a: ApiCallArgs = { url: API + path, method, secret: this.secret, headers: { "Notion-Version": VERSION }, body };
    const need = await approvalNeed(this.env, a);
    if (need) throw new Error(`Memories are in Notion, and this call is not allowed without approval: ${need.why}. Ask the owner to add allow lines for the memory tool to ${this.secret}, or use api_request, which can ask for approval.`);
    const r = (await callApi(this.env, a)) as { status: number; ok: boolean; body: string };
    let data: any;
    try { data = JSON.parse(r.body); } catch { data = {}; }
    if (r.ok) return data;
    if (r.status === 404) throw new Error("Notion cannot find the memory database or page. Check that it is shared with the Notion connection whose token is saved here.");
    throw new Error(`Notion answered ${r.status}: ${data.message ?? "no details"}`);
  }

  private all(): Promise<Page[]> {
    return (this.pages ??= (async () => {
      const out: Page[] = [];
      let cursor: string | undefined;
      for (let i = 0; i < MAX_LIST_PAGES; i++) {
        const r = await this.call("POST", `/data_sources/${this.source}/query`, { page_size: 100, ...(cursor ? { start_cursor: cursor } : {}) });
        out.push(...r.results.map(toPage).filter((p: Page) => p.name));
        if (!r.has_more) return out;
        cursor = r.next_cursor;
      }
      throw new Error(`The Notion database has more than ${MAX_LIST_PAGES * 100} pages, which is more than the memory tool can read`);
    })());
  }

  private async find(project: string, name: string): Promise<Page | undefined> {
    const found = (await this.all()).filter((p) => slug(p.project) === slug(project) && slug(p.name) === slug(name));
    if (found.length > 1) throw new Error(`Notion has ${found.length} pages named ${name} in project ${project}. Rename one of them in Notion: ${found.map((p) => p.url).join(" ")}`);
    return found[0];
  }

  async list(project?: string): Promise<MemorySummary[]> {
    return (await this.all())
      .filter((p) => project === undefined || slug(p.project) === slug(project))
      .sort((a, b) => a.project.localeCompare(b.project) || a.name.localeCompare(b.name));
  }

  async projectsWith(name: string): Promise<string[]> {
    return [...new Set((await this.all()).filter((p) => slug(p.name) === slug(name)).map((p) => p.project))].sort();
  }

  private readText = (id: string) => this.call("GET", `/pages/${id}/markdown?markdown_version=v2`);

  async get(project: string, name: string): Promise<Memory | null> {
    const p = await this.find(project, name);
    if (!p) return null;
    const { id: _id, ...memory } = p;
    const md = await this.readText(p.id);
    return { ...memory, content: md.markdown, ...(md.truncated ? { truncated: true } : {}) };
  }

  private async properties(m: { name?: string; project?: string; description?: string; type?: string }) {
    // Reuse the project's existing spelling, so "omnigate" does not become a second project next to "Omnigate".
    const project = m.project && ((await this.all()).find((p) => slug(p.project) === slug(m.project!))?.project ?? capital(m.project));
    return {
      ...(m.name ? { Name: { title: text(m.name) } } : {}),
      ...(project ? { Project: { select: { name: project } } } : {}),
      ...(m.type ? { Type: { select: { name: capital(m.type) } } } : {}),
      ...(m.description !== undefined ? { Description: { rich_text: text(m.description) } } : {}),
    };
  }

  async create(project: string, name: string, description: string, content: string, type = "note"): Promise<WriteResult> {
    if (await this.find(project, name)) return { ok: false, reason: "exists" };
    const page = toPage(await this.call("POST", "/pages", {
      parent: { type: "data_source_id", data_source_id: this.source },
      properties: await this.properties({ name, project, description, type }),
      markdown_version: "v2", markdown: content,
    }));
    (await this.all()).push(page);
    return { ok: true, memory: { ...page, content } };
  }

  async update(project: string, name: string, change: { description?: string; content?: string; type?: string }): Promise<WriteResult> {
    const p = await this.find(project, name);
    if (!p) return { ok: false, reason: "missing" };
    if (change.content !== undefined) {
      const cur = await this.readText(p.id);
      if (cur.truncated || cur.unknown_block_ids?.length || EMBEDS.test(cur.markdown)) {
        throw new Error(`Not changed: this page holds files, images, subpages or other parts that replacing the whole text could lose. Edit it in Notion (${p.url}), or change only the lines that need it with api_request: PATCH ${API}/pages/${p.id}/markdown, header Notion-Version ${VERSION}, type update_content.`);
      }
      await this.call("PATCH", `/pages/${p.id}/markdown`, { markdown_version: "v2", type: "replace_content", replace_content: { new_str: change.content } });
    }
    if (change.description !== undefined || change.type) {
      await this.call("PATCH", `/pages/${p.id}`, { properties: await this.properties({ description: change.description, type: change.type }) });
    }
    return { ok: true, memory: { ...p, description: change.description ?? p.description, content: change.content ?? "", updated_at: new Date().toISOString() } };
  }
}

// Copies memories saved before Notion was used. The originals stay where they are and are only marked as moved. A memory
// whose project and name are already in Notion is left as it is there. Returns how many are still to be copied.
export async function moveToNotion(old: StoredMemory, notion: NotionMemory): Promise<number> {
  let { batch, left } = await old.claimForMove();
  for (const m of batch) {
    try {
      await notion.create(m.project, m.name, m.description, m.content, m.type);
      await old.markMoved(m.project, m.name);
    } catch (e) { // one memory that cannot be copied must not block the tool; it is tried again on the next call
      left++;
      console.log(JSON.stringify({ memory_move_failed: String((e as Error).message ?? e).slice(0, 200) }));
    }
  }
  if (batch.length) await old.releaseMove();
  return left;
}
