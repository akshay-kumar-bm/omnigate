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
  assert.deepEqual(await memory({ action: "list" }), { memories: [] });
  const text = "Use GITHUB_TOKEN_AKSHAY for my own repos.";
  assert.equal((await memory({ action: "create", name: "github-accounts", description: "Which GitHub token to use", content: text })).saved, "created");

  const { memories } = await memory({ action: "list" });
  assert.deepEqual(memories.map((m: any) => [m.name, m.description, "content" in m]), [["github-accounts", "Which GitHub token to use", false]]);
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
  assert.equal((await memory({ action: "list" })).memories.length, 1);
  await client.close();
});

test("a full store refuses new memories but still updates", async () => {
  const core = new MemoryCore(rawStorage());
  for (let i = 0; i < MAX_MEMORIES; i++) await core.create(`m${i}`, "d", "c");
  assert.deepEqual(await core.create("one-more", "d", "c"), { ok: false, reason: "full" });
  assert.equal((await core.update("m0", { content: "new" })).ok, true);
});
