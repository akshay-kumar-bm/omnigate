// memory: one tool to list, get, create and update notes the assistant should remember between conversations
// (preferences, project facts, which secret to use for which account). Memories are returned to the model in plain
// text, so they must never hold credentials: text that looks like one is refused and pointed to set_secret.
import { z } from "zod";
import { MAX_CONTENT, MAX_MEMORIES } from "./memory-core";

export interface MemoryEnv { MEMORY_STORE?: DurableObjectNamespace<import("./memory-store").MemoryStore> }

export const memoryInput = {
  action: z.enum(["list", "get", "create", "update"]).describe("list: every memory's name and description; get: one memory in full; create: save a new one; update: change an existing one"),
  name: z.string().regex(/^[a-z0-9][a-z0-9_-]{0,63}$/).optional().describe("Short id, e.g. github-accounts (lowercase letters, digits, - and _). Required except for list"),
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

export async function runMemory(env: MemoryEnv, a: MemoryArgs) {
  if (!env.MEMORY_STORE) throw new Error("Memory storage is not set up on this server (the MEMORY_STORE binding is missing)");
  const store = env.MEMORY_STORE.get(env.MEMORY_STORE.idFromName("global"));

  if (a.action === "list") return { memories: await store.list() };
  if (!a.name) throw new Error(`name is required for action ${a.action}`);
  const missing = () => new Error(`No memory named ${a.name}. Use action list to see the names, or create to save a new one.`);
  if (a.action === "get") {
    const memory = await store.get(a.name);
    if (!memory) throw missing();
    return memory;
  }

  if (looksLikeCredential(`${a.description ?? ""}\n${a.content ?? ""}`)) {
    throw new Error("Not saved: this looks like it contains a token or key, and memories are readable text. Store the credential with set_secret and put only the secret's NAME in the memory.");
  }
  if (a.action === "create" && (!a.description || !a.content)) throw new Error("description and content are required for action create");
  if (a.action === "update" && a.description === undefined && a.content === undefined) throw new Error("Pass description, content or both to update");
  const r = a.action === "create"
    ? await store.create(a.name, a.description!, a.content!)
    : await store.update(a.name, { description: a.description, content: a.content });
  if (!r.ok) {
    if (r.reason === "missing") throw missing();
    if (r.reason === "exists") throw new Error(`A memory named ${a.name} already exists. Use action get to read it, then update to change it.`);
    throw new Error(`Memory is full (${MAX_MEMORIES}). Update an existing memory instead of creating a new one.`);
  }
  return { saved: a.action === "create" ? "created" : "updated", name: r.memory.name, updated_at: r.memory.updated_at };
}
