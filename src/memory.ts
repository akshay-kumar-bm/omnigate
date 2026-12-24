// memory: one tool to list, get, create and update notes the assistant should remember between conversations
// (preferences, project facts, which secret to use for which account). They live in the owner's Notion database when
// NOTION_MEMORY_SOURCE is set (notion-memory.ts), otherwise in the MemoryStore Durable Object. Memories are returned to the model in plain
// text, so they must never hold credentials: text that looks like one is refused and pointed to set_secret.
import { z } from "zod";
import type { ApiCallEnv } from "./api-call";
import { DEFAULT_PROJECT, MAX_CONTENT, MAX_MEMORIES, MEMORY_TYPES, type MemorySummary } from "./memory-core";
import { moveToNotion, NotionMemory } from "./notion-memory";

export interface MemoryEnv {
  MEMORY_STORE?: DurableObjectNamespace<import("./memory-store").MemoryStore>;
  NOTION_MEMORY_SOURCE?: string; // data source id of the Notion database that holds the memories; empty = Durable Object
  NOTION_MEMORY_SECRET?: string; // Infisical name of the Notion token (default NOTION_TOKEN)
}

const ID = /^[a-z0-9][a-z0-9_-]{0,63}$/;

export const memoryInput = {
  action: z.enum(["list", "get", "create", "update"]).describe("list: a tree of all projects and their memories (name, description, date); get: one memory in full; create: save a new one; update: change an existing one"),
  project: z.string().trim().min(1).max(64).regex(/^[^,]*$/, "no commas").optional().describe(`Project the memory belongs to, e.g. omnigate. list: show only this project. create: default ${DEFAULT_PROJECT}, for things that fit no project. get and update: needed only if several projects have a memory with this name`),
  name: z.string().trim().min(1).max(200).optional().describe("Short id, e.g. github-accounts (prefer lowercase letters, digits and -), or the title shown by list. Required except for list"),
  type: z.enum(MEMORY_TYPES).optional().describe("note: a fact or preference (default); skill: steps to follow for a kind of task; document: a complete text"),
  description: z.string().trim().min(1).max(200).optional().describe("One line saying what the memory is about, shown by list. Required for create"),
  content: z.string().trim().min(1).max(MAX_CONTENT).optional().describe("The information to remember. Required for create. On update it replaces the whole text, so get the memory first and send it back complete"),
};
const schema = z.object(memoryInput);
export type MemoryArgs = z.infer<typeof schema>;

// Well-known credential formats only, so ordinary notes (which may mention secret NAMES) are never refused.
const CREDENTIALS = [
  /\bgh[pousr]_[A-Za-z0-9]{20,}/, /\bgithub_pat_[A-Za-z0-9_]{20,}/, /\bglpat-[A-Za-z0-9_-]{16,}/,
  /\bsk-[A-Za-z0-9_-]{20,}/, /\b[sr]k_(live|test)_[A-Za-z0-9]{16,}/, /\bxox[abeprs]-[A-Za-z0-9-]{10,}/,
  /\b(AKIA|ASIA)[A-Z0-9]{16}\b/, /\bAIza[A-Za-z0-9_-]{30,}/, /\bntn_[A-Za-z0-9]{20,}/, /\blin_api_[A-Za-z0-9]{20,}/,
  /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/, /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
];
export const looksLikeCredential = (text: string) => CREDENTIALS.some((re) => re.test(text));

// One line per memory, grouped by project: compact for the model, and readable when shown to the user as is.
export function memoryTree(memories: MemorySummary[]): string {
  const projects = [...new Set(memories.map((m) => m.project))];
  return projects.flatMap((p) => {
    const own = memories.filter((m) => m.project === p);
    return [`${p} (${own.length})`, ...own.map((m, i) => `${i === own.length - 1 ? "└─" : "├─"} ${m.name}${m.type && m.type !== "note" ? ` (${m.type})` : ""}: ${m.description.replace(/\s+/g, " ")} [${m.updated_at.slice(0, 10)}]`)];
  }).join("\n");
}

export async function runMemory(env: MemoryEnv & ApiCallEnv, a: MemoryArgs) {
  const own = env.MEMORY_STORE?.get(env.MEMORY_STORE.idFromName("global"));
  const notion = env.NOTION_MEMORY_SOURCE ? new NotionMemory(env, env.NOTION_MEMORY_SOURCE, env.NOTION_MEMORY_SECRET) : undefined;
  const store = notion ?? own;
  if (!store) throw new Error("Memory storage is not set up on this server (the MEMORY_STORE binding is missing)");
  if (!notion) for (const id of [a.project, a.name]) if (id !== undefined && !ID.test(id)) throw new Error(`${id}: use lowercase letters, digits, - and _ (at most 64)`);
  const left = notion && own ? await moveToNotion(own, notion) : 0;

  if (a.action === "list") {
    const memories = await store.list(a.project);
    return { total: memories.length, tree: memoryTree(memories), ...(left ? { note: `${left} older memories are not in Notion yet. They are kept, and copying goes on with the next calls` } : {}) };
  }
  if (!a.name) throw new Error(`name is required for action ${a.action}`);
  let project = a.project ?? DEFAULT_PROJECT;
  if (a.project === undefined && a.action !== "create") {
    const found = await store.projectsWith(a.name);
    if (found.length > 1) throw new Error(`Several projects have a memory named ${a.name} (${found.join(", ")}); pass project to choose one`);
    project = found[0] ?? project;
  }
  const missing = () => new Error(`No memory named ${a.name}${a.project ? ` in project ${a.project}` : ""}. Use action list to see the names, or create to save a new one.`);
  if (a.action === "get") {
    const memory = await store.get(project, a.name);
    if (!memory) throw missing();
    return memory;
  }

  if (looksLikeCredential(`${a.description ?? ""}\n${a.content ?? ""}`)) {
    throw new Error("Not saved: this looks like it contains a token or key, and memories are readable text. Store the credential with set_secret and put only the secret's NAME in the memory.");
  }
  if (a.action === "create" && (!a.description || !a.content)) throw new Error("description and content are required for action create");
  if (a.action === "update" && a.description === undefined && a.content === undefined && !a.type) throw new Error("Pass description, content or both to update (or type)");
  const r = a.action === "create"
    ? await store.create(project, a.name, a.description!, a.content!, a.type)
    : await store.update(project, a.name, { description: a.description, content: a.content, type: a.type });
  if (!r.ok) {
    if (r.reason === "missing") throw missing();
    if (r.reason === "exists") throw new Error(`A memory named ${a.name} already exists in project ${project}. Use action get to read it, then update to change it.`);
    throw new Error(`Memory is full (${MAX_MEMORIES}). Update an existing memory instead of creating a new one.`);
  }
  return { saved: a.action === "create" ? "created" : "updated", project: r.memory.project, name: r.memory.name, updated_at: r.memory.updated_at, ...(r.memory.url ? { url: r.memory.url } : {}) };
}
