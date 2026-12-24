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
  assert.match(list.tree, /^general \(1\)\n└─ github-accounts: Which GitHub token to use \[\d{4}-\d\d-\d\d\]$/);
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
  assert.match((await memory({ action: "create", name: "c", description: "d" })).error, /content are required/);
  assert.match((await memory({ action: "update", name: "a" })).error, /description, content or both/);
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
  for (let i = 0; i < MAX_MEMORIES; i++) await core.create("general", `m${i}`, "d", "c");
  assert.deepEqual(await core.create("p", "one-more", "d", "c"), { ok: false, reason: "full" });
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
    "agentflow (1)", `└─ stack: Tech used [${day}]`,
    "general (1)", `└─ style: How I like replies [${day}]`,
    "omnigate (2)", `├─ stack: Tech used [${day}]`, `└─ tokens: Which token to use [${day}]`,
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
  assert.equal((await core.create("general", "old", "d", "x")).ok, false);
  assert.equal((await core.update("general", "old", { content: "new" })).ok, true);
  assert.equal((await core.list()).length, 1);
  assert.equal((await core.get("general", "old"))!.content, "new");
});
