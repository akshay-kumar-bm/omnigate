// The memory tool through the real MCP server: list, get, create, update, and credentials kept out.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { createServer } from "../src/server";
import { MAX_MEMORIES, MemoryCore } from "../src/memory-core";
import { testEnv } from "./helpers";

function rawStorage() {
  const m = new Map<string, any>();
  return { get: async (k: string) => m.get(k), put: async (k: string, v: unknown) => { m.set(k, structuredClone(v)); }, delete: async (k: string) => m.delete(k), list: async () => new Map(m) } as any;
}

async function connect(extra: Record<string, unknown> = {}) {
  const core = new MemoryCore(rawStorage());
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test", version: "1" });
  await createServer(testEnv({ MEMORY_STORE: { idFromName: (n: string) => n, get: () => core }, ...extra })).connect(a as any);
  await client.connect(b);
  const memory = async (args: Record<string, unknown>) => {
    const r: any = await client.callTool({ name: "memory", arguments: args });
    const text = r.content[0].text as string;
    return r.isError ? { error: text } : JSON.parse(text);
  };
  return { client, memory };
}

test("create, list, get and update a memory with the one tool", async () => {
  const { client, memory } = await connect();
  assert.deepEqual(await memory({ action: "list" }), { total: 0, tree: "" });
  const text = "Use GITHUB_TOKEN_AKSHAY for my own repos.";
  assert.equal((await memory({ action: "create", name: "github-accounts", description: "Which GitHub token to use", content: text })).saved, "created");

  const list = await memory({ action: "list" });
  assert.equal(list.total, 1);
  assert.match(list.tree, /^general \(1\)\n└─ notes\n   └─ github-accounts: Which GitHub token to use \[\d{4}-\d\d-\d\d\]$/);
  assert.equal((await memory({ action: "get", name: "github-accounts" })).content, text);

  assert.equal((await memory({ action: "update", name: "github-accounts", content: "Changed." })).saved, "updated");
  const after = await memory({ action: "get", name: "github-accounts" });
  assert.equal(after.content, "Changed.");
  assert.equal(after.description, "Which GitHub token to use"); // left out, so kept
  await client.close();
});

test("create never overwrites, update never creates, get reports a missing name", async () => {
  const { client, memory } = await connect();
  await memory({ action: "create", name: "a", description: "d", content: "first" });
  assert.match((await memory({ action: "create", name: "a", description: "d", content: "second" })).error, /already exists/);
  assert.equal((await memory({ action: "get", name: "a" })).content, "first");
  assert.match((await memory({ action: "update", name: "b", content: "x" })).error, /No memory named b/);
  assert.match((await memory({ action: "get", name: "b" })).error, /No memory named b/);
  assert.match((await memory({ action: "get" })).error, /name is required/);
  assert.match((await memory({ action: "create", name: "c", description: "d" })).error, /content \(or file\) are required/);
  assert.match((await memory({ action: "update", name: "a" })).error, /content or file to update/);
  await client.close();
});

test("text holding a token is refused on create and update, and not echoed back", async () => {
  const { client, memory } = await connect();
  const token = "ghp_" + "a1B2".repeat(9);
  const r = await memory({ action: "create", name: "t", description: "d", content: `my token is ${token}` });
  assert.match(r.error, /set_secret/);
  assert.ok(!r.error.includes(token));
  await memory({ action: "create", name: "ok", description: "d", content: "fine" });
  assert.match((await memory({ action: "update", name: "ok", content: token })).error, /set_secret/);
  assert.equal((await memory({ action: "get", name: "ok" })).content, "fine");
  assert.equal((await memory({ action: "list" })).total, 1);
  await client.close();
});

test("a full store refuses new memories but still updates", async () => {
  const core = new MemoryCore(rawStorage());
  for (let i = 0; i < MAX_MEMORIES; i++) await core.create("general", `m${i}`, { description: "d", content: "c" });
  assert.deepEqual(await core.create("p", "one-more", { description: "d", content: "c" }), { ok: false, reason: "full" });
  assert.equal((await core.update("general", "m0", { content: "new" })).ok, true);
});

test("projects: the same name in two projects, a tree by project, and one project only", async () => {
  const { client, memory } = await connect();
  const day = new Date().toISOString().slice(0, 10);
  await memory({ action: "create", project: "omnigate", name: "stack", description: "Tech used", content: "Worker" });
  await memory({ action: "create", project: "agentflow", name: "stack", description: "Tech used", content: "Next.js" });
  await memory({ action: "create", project: "omnigate", name: "tokens", description: "Which token\nto use", content: "x" });
  await memory({ action: "create", name: "style", description: "How I like replies", content: "Short" });
  assert.equal((await memory({ action: "list" })).tree, [
    "agentflow (1)", "└─ notes", `   └─ stack: Tech used [${day}]`,
    "general (1)", "└─ notes", `   └─ style: How I like replies [${day}]`,
    "omnigate (2)", "└─ notes", `   ├─ stack: Tech used [${day}]`, `   └─ tokens: Which token to use [${day}]`,
  ].join("\n"));
  assert.equal((await memory({ action: "list", project: "agentflow" })).total, 1);

  assert.equal((await memory({ action: "get", project: "agentflow", name: "stack" })).content, "Next.js");
  assert.match((await memory({ action: "get", name: "stack" })).error, /agentflow, omnigate.*pass project/);
  assert.equal((await memory({ action: "update", name: "tokens", content: "y" })).project, "omnigate"); // only one has it
  await memory({ action: "update", project: "omnigate", name: "stack", content: "Worker and KV" });
  assert.equal((await memory({ action: "get", project: "agentflow", name: "stack" })).content, "Next.js");
  assert.match((await memory({ action: "get", project: "agentflow", name: "tokens" })).error, /in project agentflow/);
  await client.close();
});

test("a memory saved before projects existed is in general and can be updated", async () => {
  const s = rawStorage();
  await s.put("mem:old", { name: "old", description: "d", content: "c", created_at: "2026-12-24T00:00:00.000Z", updated_at: "2026-12-24T00:00:00.000Z" });
  const core = new MemoryCore(s);
  assert.deepEqual((await core.list()).map((m) => [m.project, m.name]), [["general", "old"]]);
  assert.equal((await core.create("general", "old", { description: "d", content: "x" })).ok, false);
  assert.equal((await core.update("general", "old", { content: "new" })).ok, true);
  assert.equal((await core.list()).length, 1);
  assert.equal((await core.get("general", "old"))!.content, "new");
});

test("types, links in both directions, and the tree", async () => {
  const { client, memory } = await connect();
  const day = new Date().toISOString().slice(0, 10);
  await memory({ action: "create", project: "agentflow", type: "document", name: "spec", description: "Product spec", content: "Deploy with [[deploy]]. Style: [[general/style]]. Later: [[pricing]]." });
  const r = await memory({ action: "create", project: "agentflow", type: "skill", name: "deploy", description: "How to deploy", content: "1. Read [[spec]]. 2. See [[style]]." });
  assert.deepEqual(r.broken_links, ["style"]);
  await memory({ action: "create", name: "style", description: "Style", content: "Short" });
  assert.equal((await memory({ action: "list" })).tree, [
    "agentflow (2)", "├─ skills", `│  └─ deploy: How to deploy → spec, general/style [${day}]`,
    "└─ documents", `   └─ spec: Product spec → deploy, general/style, pricing (missing) [${day}]`,
    "general (1)", "└─ notes", `   └─ style: Style [${day}]`,
  ].join("\n"));
  const spec = await memory({ action: "get", name: "spec" });
  assert.deepEqual(spec.links_to.map((l: any) => `${l.project}/${l.name}`), ["agentflow/deploy", "general/style"]);
  assert.deepEqual(spec.broken_links, ["pricing"]);
  assert.deepEqual(spec.linked_from.map((l: any) => l.name), ["deploy"]);
  assert.equal((await memory({ action: "list", type: "skill" })).total, 1);
  await memory({ action: "update", name: "spec", content: "No links now" });
  assert.deepEqual((await memory({ action: "get", name: "deploy" })).linked_from, []);
  await client.close();
});

test("search needs every word and ranks names first", async () => {
  const { client, memory } = await connect();
  await memory({ action: "create", name: "misc", description: "d", content: "The invoice template is blue" });
  await memory({ action: "create", type: "skill", name: "invoice-template", description: "Write one", content: "Steps" });
  const r = await memory({ action: "search", query: "Template invoice" });
  assert.deepEqual(r.results.map((x: any) => x.name), ["invoice-template", "misc"]);
  assert.match(r.results[1].excerpt, /invoice template is blue/);
  assert.equal((await memory({ action: "search", query: "invoice green" })).total, 0);
  assert.match((await memory({ action: "search" })).error, /query is required/);
  await client.close();
});

test("a long document is read in parts", async () => {
  const { client, memory } = await connect();
  const text = "a".repeat(40_000) + "b".repeat(100);
  await memory({ action: "create", type: "document", name: "long", description: "d", content: text });
  const one = await memory({ action: "get", name: "long" });
  assert.equal(one.total_characters, 40_100);
  const two = await memory({ action: "get", name: "long", offset: one.next_offset });
  assert.equal(one.content + two.content, text);
  assert.equal(two.next_offset, undefined);
  await client.close();
});

const R2 = { R2_ACCOUNT_ID: "acc", R2_BUCKET: "bkt", R2_ACCESS_KEY_ID: "id", R2_SECRET_ACCESS_KEY: "key" };
// A fake R2 bucket: HEAD, GET, and PUT with x-amz-copy-source.
function fakeR2(objects: Record<string, { type: string; body: string }>) {
  const original = globalThis.fetch;
  globalThis.fetch = (async (input: any, init?: any) => {
    const q = new Request(input, init), key = decodeURIComponent(new URL(q.url).pathname.slice(1)), o = objects[key];
    if (q.method === "PUT") {
      objects[key] = objects[q.headers.get("x-amz-copy-source")!.replace("/bkt/", "")];
      return new Response("<CopyObjectResult/>");
    }
    if (!o) return new Response(null, { status: 404 });
    return new Response(q.method === "HEAD" ? null : o.body, { headers: { "content-type": o.type, "content-length": String(o.body.length) } });
  }) as any;
  return () => { globalThis.fetch = original; };
}

test("a file is copied to permanent storage and comes back as a link; text files fill the content", async () => {
  const id = "11111111-1111-4111-8111-111111111111", tmp = (n: string) => `tmp/${id}/${n}`;
  const objects: Record<string, { type: string; body: string }> = {
    [tmp("resume.pdf")]: { type: "application/pdf", body: "%PDF" }, [tmp("guide.md")]: { type: "text/markdown", body: "# Guide\nSee [[resume]]" },
    [tmp("bad.txt")]: { type: "text/plain", body: "ghp_" + "a1B2".repeat(9) },
  };
  const restore = fakeR2(objects);
  const { client, memory } = await connect(R2);
  try {
    const r = await memory({ action: "create", type: "document", name: "resume", description: "My resume", file: tmp("resume.pdf") });
    assert.equal(r.file, "resume.pdf");
    assert.match(r.note, /content/);
    const kept = Object.keys(objects).find((k) => k.startsWith("memory/"))!;
    assert.match(kept, /^memory\/[0-9a-f-]{36}\/resume\.pdf$/);
    const got = await memory({ action: "get", name: "resume" });
    assert.ok(got.file.download_url.startsWith(`https://bkt.acc.r2.cloudflarestorage.com/${kept}?`));
    assert.match((await memory({ action: "list" })).tree, /resume: My resume \(file: resume\.pdf, 1 KB\)/);

    await memory({ action: "create", type: "document", name: "guide", description: "Guide", file: tmp("guide.md") });
    assert.deepEqual((await memory({ action: "get", name: "guide" })).links_to.map((l: any) => l.name), ["resume"]);
    await memory({ action: "update", name: "resume", description: "My 2026 resume" });
    assert.equal((await memory({ action: "get", name: "resume" })).file.name, "resume.pdf"); // left out, so kept

    const count = Object.keys(objects).length;
    assert.match((await memory({ action: "create", name: "bad", description: "d", file: tmp("bad.txt") })).error, /set_secret/);
    assert.match((await memory({ action: "create", name: "resume", description: "d", file: tmp("resume.pdf") })).error, /already exists/);
    assert.match((await memory({ action: "create", name: "x", description: "d", file: tmp("none.pdf") })).error, /not found/);
    assert.match((await memory({ action: "create", name: "x", description: "d", file: "https://evil.example/tmp/a.pdf" })).error, /get_upload_url/);
    assert.equal(Object.keys(objects).length, count); // refused saves leave no file behind
  } finally { restore(); await client.close(); }
});
