// The memory tool with its Notion storage, through the real MCP server, against a fake Notion API.
import { afterEach, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { createServer } from "../src/server";
import { infisical } from "../src/infisical";
import { MemoryCore } from "../src/memory-core";
import { testEnv } from "./helpers";

const TOKEN = "ntn-test-token-value";
let comment: string;
let pages: any[];
let calls: { method: string; path: string; body: any; auth: string | null }[];
const saved = { ...infisical }, realFetch = globalThis.fetch;

function addPage(name: string, project: string | null, description: string, markdown: string, type = "Note") {
  const id = `page-${pages.length + 1}`;
  pages.push({ id, url: `https://app.notion.com/p/${id}`, created_time: "2026-12-24T10:00:00.000Z", last_edited_time: "2026-12-24T10:00:00.000Z", markdown,
    properties: { Name: { title: [{ plain_text: name }] }, Type: { select: { name: type } }, Project: { select: project ? { name: project } : null }, Description: { rich_text: [{ plain_text: description }] } } });
  return pages.at(-1);
}

function rawStorage() {
  const m = new Map<string, any>();
  return { get: async (k: string) => m.get(k), put: async (k: string, v: unknown) => { m.set(k, structuredClone(v)); }, delete: async (k: string) => m.delete(k), list: async () => new Map(m) } as any;
}

beforeEach(() => {
  comment = "hosts: api.notion.com"; pages = []; calls = [];
  Object.assign(infisical, { secretIndex: async () => new Map([["NOTION_TOKEN", ["/notion"]]]), getSecretValue: async () => ({ value: TOKEN, comment }) });
  globalThis.fetch = (async (req: Request) => {
    const url = new URL(req.url), method = req.method, sent = await req.text(), body = sent ? JSON.parse(sent) : undefined;
    calls.push({ method, path: url.pathname, body, auth: req.headers.get("authorization") });
    const json = (v: unknown, status = 200) => new Response(JSON.stringify(v), { status, headers: { "content-type": "application/json" } });
    if (url.hostname !== "api.notion.com") return json({}, 500);
    if (url.pathname === "/v1/data_sources/ds/query") {
      const from = Number(body.start_cursor ?? 0), size = 2; // small pages, so paging is exercised
      const more = from + size < pages.length;
      return json({ results: pages.slice(from, from + size), has_more: more, next_cursor: more ? String(from + size) : null });
    }
    if (url.pathname === "/v1/pages") {
      const p = body.properties;
      if (p.Name.title[0].text.content === "bad") return json({ message: "body failed validation" }, 400);
      return json(addPage(p.Name.title[0].text.content, p.Project.select.name, p.Description.rich_text[0].text.content, body.markdown, p.Type.select.name));
    }
    const m = url.pathname.match(/^\/v1\/pages\/([^/]+)(\/markdown)?$/), page = pages.find((p) => p.id === m?.[1]);
    if (!page) return json({ message: "Could not find" }, 404);
    if (m![2]) {
      if (method === "PATCH") page.markdown = body.replace_content.new_str;
      return json({ markdown: page.markdown, truncated: false, unknown_block_ids: [] });
    }
    if (body.properties.Description) page.properties.Description = { rich_text: [{ plain_text: body.properties.Description.rich_text[0].text.content }] };
    if (body.properties.Type) page.properties.Type = body.properties.Type;
    return json(page);
  }) as typeof fetch;
});
afterEach(() => { Object.assign(infisical, saved); globalThis.fetch = realFetch; });

async function connect(core = new MemoryCore(rawStorage())) {
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test", version: "1" });
  await createServer(testEnv({ NOTION_MEMORY_SOURCE: "ds", DEFAULT_ENVIRONMENT: "dev", INFISICAL_HOST: "https://us.infisical.com", MEMORY_STORE: { idFromName: (n: string) => n, get: () => core } })).connect(a as any);
  await client.connect(b);
  const memory = async (args: Record<string, unknown>) => {
    const r: any = await client.callTool({ name: "memory", arguments: args });
    return r.isError ? { error: r.content[0].text as string } : JSON.parse(r.content[0].text);
  };
  return { client, memory, core };
}
const writes = () => calls.filter((c) => c.method === "PATCH" || c.path === "/v1/pages");

test("create, list, get and update are Notion pages", async () => {
  addPage("GitHub accounts", "Omnigate", "Which token", "Use A");
  addPage("Deploy steps", "Omnigate", "How to deploy", "Merge it", "Skill");
  const { client, memory } = await connect();
  const r = await memory({ action: "create", project: "omnigate", name: "stack", description: "Tech used", content: "Worker" });
  assert.equal(r.project, "Omnigate"); // the existing project, not a second one
  assert.equal(r.url, "https://app.notion.com/p/page-3");
  assert.equal((await memory({ action: "create", project: "agentflow", name: "x", description: "d", content: "c", type: "document" })).project, "Agentflow");
  assert.match((await memory({ action: "list" })).tree, /^Agentflow \(1\)\n└─ x \(document\): d .*\nOmnigate \(3\)\n├─ Deploy steps \(skill\): How to deploy .*\n├─ GitHub accounts: Which token .*\n└─ stack: /);
  assert.equal((await memory({ action: "list", project: "omnigate" })).total, 3);

  assert.equal((await memory({ action: "get", name: "github-accounts" })).content, "Use A"); // title matched by its short form
  await memory({ action: "update", name: "GitHub accounts", content: "Use B" });
  await memory({ action: "update", name: "GitHub accounts", description: "New" });
  const after = await memory({ action: "get", name: "github-accounts" });
  assert.deepEqual([after.content, after.description], ["Use B", "New"]);
  assert.match((await memory({ action: "create", project: "Omnigate", name: "github-accounts", description: "d", content: "c" })).error, /already exists/);
  assert.match((await memory({ action: "get", name: "nope" })).error, /No memory named nope/);
  assert.ok(calls.every((c) => c.auth === `Bearer ${TOKEN}`));
  await client.close();
});

test("older memories are copied once, without duplicates, and the originals stay", async () => {
  const core = new MemoryCore(rawStorage());
  for (let i = 0; i < 12; i++) await core.create("general", `m${i}`, "d", `text ${i}`);
  addPage("M1", "General", "already here", "mine"); // same name as an old memory: kept as it is
  const { client, memory } = await connect(core);
  const first = await memory({ action: "list" });
  assert.equal(first.total, 10);
  assert.match(first.note, /^2 older memories/);
  const second = await memory({ action: "list" });
  assert.deepEqual([second.total, second.note], [12, undefined]);
  assert.equal((await memory({ action: "get", name: "m1" })).content, "mine");
  assert.equal((await memory({ action: "get", name: "m7" })).content, "text 7");
  assert.equal(writes().length, 11);
  assert.equal((await core.list()).length, 12);
  await client.close();
});

test("one memory that cannot be copied does not block the others, and only one call copies at a time", async () => {
  const core = new MemoryCore(rawStorage());
  await core.create("general", "bad", "d", "c");
  await core.create("general", "good", "d", "c");
  assert.equal((await core.claimForMove()).batch.length, 2);
  assert.deepEqual(await core.claimForMove(), { batch: [], left: 2 }); // someone else is copying
  await core.releaseMove();
  const { client, memory } = await connect(core);
  const r = await memory({ action: "list" });
  assert.equal(r.total, 1);
  assert.match(r.note, /^1 older/);
  await client.close();
});

test("a page with files or images is not replaced as a whole", async () => {
  const page = addPage("Resume", "General", "d", 'Text\n\n<pdf source="https://x">cv</pdf>', "Document");
  const { client, memory } = await connect();
  assert.match((await memory({ action: "update", name: "resume", content: "new" })).error, /Not changed.*update_content/);
  assert.match(page.markdown, /<pdf/);
  assert.equal((await memory({ action: "update", name: "resume", description: "My resume" })).saved, "updated");
  await client.close();
});

test("tokens are refused, and the secret's approval policy and hosts are kept", async () => {
  const { client, memory } = await connect();
  assert.match((await memory({ action: "create", name: "t", description: "d", content: "ghp_" + "a1B2".repeat(9) })).error, /set_secret/);
  comment = "hosts: api.notion.com\napprove: writes\nallow: POST api.notion.com/v1/data_sources/*/query";
  assert.match((await memory({ action: "create", name: "a", description: "d", content: "c" })).error, /not allowed without approval/);
  assert.equal(writes().length, 0);
  comment = "";
  const before = calls.length;
  assert.ok((await memory({ action: "list" })).error);
  assert.equal(calls.length, before); // nothing is sent
  await client.close();
});
