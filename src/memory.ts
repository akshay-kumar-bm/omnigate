// memory: one tool to list, search, get, create and update what the assistant should keep between conversations: notes,
// skills (instructions to follow) and documents, linked to each other with [[name]], each with an optional original file
// (PDF, Word, image) kept in R2. Text is returned to the model as is, so it must never hold credentials: text that looks
// like one is refused and pointed to set_secret.
import { z } from "zod";
import { DEFAULT_PROJECT, MAX_CONTENT, MAX_MEMORIES, TYPES, resolveLink, type MemorySummary, type StoredFile } from "./memory-core";
import { downloadLink, fetchStored, keepStored, type UploadEnv } from "./uploads";

export interface MemoryEnv extends UploadEnv { MEMORY_STORE?: DurableObjectNamespace<import("./memory-store").MemoryStore> }

const ID = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const PART = 40_000; // characters of content per get

export const memoryInput = {
  action: z.enum(["list", "search", "get", "create", "update"]).describe("list: a tree of all projects and their items (name, description, links, file, date); search: find items by words in their name, description or text; get: one item in full; create: save a new one; update: change an existing one"),
  project: z.string().regex(ID).optional().describe(`Project the item belongs to, e.g. omnigate (same format as name). list and search: only this project. create: default ${DEFAULT_PROJECT}, for things that fit no project. get and update: needed only if several projects have an item with this name`),
  type: z.enum(TYPES).optional().describe("note (default): a fact or preference; skill: step-by-step instructions to follow for a kind of task; document: a complete text or file, e.g. a spec or a resume. list and search: only this type"),
  name: z.string().regex(ID).optional().describe("Short id, e.g. github-accounts (lowercase letters, digits, - and _). Required for get, create and update"),
  description: z.string().trim().min(1).max(200).optional().describe("One line saying what the item is about (for a skill: when to use it), shown by list. Required for create"),
  content: z.string().trim().min(1).max(MAX_CONTENT).optional().describe("The text, Markdown. Required for create unless file is given. Link to another item with [[name]] or [[project/name]]. With a PDF, Word or image file, put its text or a summary here so it can be read and searched. On update it replaces the whole text, so get the item first (every part) and send it back complete"),
  file: z.string().max(3000).optional().describe("Keep an original file with the item (PDF, Word, image, ...; max 40 MB): the download URL or key from get_upload_url (upload first) or from api_request with save_response. A text file (md, txt, csv, json) fills content by itself when content is left out. On update it replaces the attached file"),
  query: z.string().trim().min(1).max(200).optional().describe("search: words that must all appear"),
  offset: z.number().int().min(0).optional().describe("get: where to continue a long text (next_offset of the previous part)"),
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

const size = (bytes: number) => (bytes < 1024 * 1024 ? `${Math.max(1, Math.round(bytes / 1024))} KB` : `${(bytes / 1024 / 1024).toFixed(1)} MB`);
const isText = (contentType: string) => /^(text\/|application\/(json|xml|yaml)\b)/i.test(contentType);

// project > type > item, one line per item: compact for the model, and readable when shown to the user as is. `all` is what
// links are resolved against (the listed items may be only one project).
export function memoryTree(items: MemorySummary[], all: MemorySummary[] = items): string {
  const line = (m: MemorySummary) => {
    const links = m.links.map((l) => {
      const to = resolveLink(all, m.project, l);
      return to ? (to.project === m.project ? to.name : `${to.project}/${to.name}`) : `${l} (missing)`;
    });
    return `${m.name}: ${m.description.replace(/\s+/g, " ")}${m.file ? ` (file: ${m.file.name}, ${size(m.file.bytes)})` : ""}${links.length ? ` → ${links.join(", ")}` : ""} [${m.updated_at.slice(0, 10)}]`;
  };
  return [...new Set(items.map((m) => m.project))].flatMap((p) => {
    const own = items.filter((m) => m.project === p);
    const types = TYPES.filter((t) => own.some((m) => m.type === t));
    return [`${p} (${own.length})`, ...types.flatMap((t, ti) => {
      const lastType = ti === types.length - 1;
      const group = own.filter((m) => m.type === t);
      return [`${lastType ? "└─" : "├─"} ${t}s`, ...group.map((m, i) => `${lastType ? "   " : "│  "}${i === group.length - 1 ? "└─" : "├─"} ${line(m)}`)];
    })];
  }).join("\n");
}

export async function runMemory(env: MemoryEnv, a: MemoryArgs) {
  if (!env.MEMORY_STORE) throw new Error("Memory storage is not set up on this server (the MEMORY_STORE binding is missing)");
  const store = env.MEMORY_STORE.get(env.MEMORY_STORE.idFromName("global"));

  if (a.action === "list") {
    const all = await store.list();
    const items = all.filter((m) => (!a.project || m.project === a.project) && (!a.type || m.type === a.type));
    return { total: items.length, tree: memoryTree(items, all) };
  }
  if (a.action === "search") {
    if (!a.query) throw new Error("query is required for action search");
    const found = await store.search(a.query, a.project, a.type);
    return { total: found.length, results: found.map(({ project, type, name, description, file, excerpt }) => ({ project, type, name, description, file: file?.name, excerpt: excerpt || undefined })) };
  }
  if (!a.name) throw new Error(`name is required for action ${a.action}`);
  let project = a.project ?? DEFAULT_PROJECT;
  if (a.project === undefined && a.action !== "create") {
    const found = await store.projectsWith(a.name);
    if (found.length > 1) throw new Error(`Several projects have a memory named ${a.name} (${found.join(", ")}); pass project to choose one`);
    project = found[0] ?? project;
  }
  const missing = () => new Error(`No memory named ${a.name}${a.project ? ` in project ${a.project}` : ""}. Use action list to see the names, or create to save a new one.`);
  const exists = () => new Error(`A memory named ${a.name} already exists in project ${project}. Use action get to read it, then update to change it.`);
  if (a.action === "get") {
    const item = await store.get(project, a.name);
    if (!item) throw missing();
    const { links: _, file, content, ...rest } = item;
    const from = a.offset ?? 0, end = from + PART;
    return {
      ...rest,
      content: content.slice(from, end),
      ...(content.length > PART ? { total_characters: content.length, next_offset: end < content.length ? end : undefined } : {}),
      ...(file ? { file: { name: file.name, content_type: file.content_type, size: size(file.bytes), ...(await downloadLink(env, file.key)) } } : {}),
    };
  }

  const refuseCredentials = (text: string) => {
    if (looksLikeCredential(text)) throw new Error("Not saved: this looks like it contains a token or key, and memories are readable text. Store the credential with set_secret and put only the secret's NAME in the memory.");
  };
  refuseCredentials(`${a.description ?? ""}\n${a.content ?? ""}`);
  if (a.action === "create" && (!a.description || (!a.content && !a.file))) throw new Error("description and content (or file) are required for action create");
  if (a.action === "update" && [a.type, a.description, a.content, a.file].every((v) => v === undefined)) throw new Error("Pass type, description, content or file to update");

  let content = a.content, file: StoredFile | undefined;
  if (a.file) {
    // Checked before the copy, so a refused save leaves no file behind.
    const taken = (await store.projectsWith(a.name)).includes(project);
    if (a.action === "create" ? taken : !taken) throw a.action === "create" ? exists() : missing();
    const stored = await keepStored(env, a.file, async (info) => {
      if (content !== undefined || !isText(info.content_type)) return;
      const text = new TextDecoder().decode((await fetchStored(env, a.file!)).bytes).trim();
      if (text.length > MAX_CONTENT) return; // too long to be content: only the file is kept
      refuseCredentials(text);
      content = text || undefined;
    });
    file = stored;
  }
  const change = { type: a.type, description: a.description, content, file };
  const r = a.action === "create" ? await store.create(project, a.name, { ...change, description: a.description! }) : await store.update(project, a.name, change);
  if (!r.ok) {
    if (r.reason === "missing") throw missing();
    if (r.reason === "exists") throw exists();
    throw new Error(`Memory is full (${MAX_MEMORIES}). Update an existing memory instead of creating a new one.`);
  }
  const m = r.memory;
  const all = m.links.length ? await store.list() : [];
  const broken = m.links.filter((l) => !resolveLink(all, project, l));
  return {
    saved: a.action === "create" ? "created" : "updated", project: m.project, type: m.type, name: m.name, updated_at: m.updated_at,
    ...(file ? { file: file.name } : {}),
    ...(broken.length ? { broken_links: broken } : {}),
    ...(file && content === undefined ? { note: "Only the file was changed. To make it readable and searchable, also update content with its text or a summary." } : {}),
  };
}
