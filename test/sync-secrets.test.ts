// sync_secrets through the real MCP server, with an in-memory Infisical: what it creates, what the human sees, and
// what it refuses. Slack is off, so approvals are made directly in the store.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { createServer } from "../src/server";
import { infisical } from "../src/infisical";
import { memoryKV } from "./helpers";

const TOKEN = "vercel-real-token-1234567890";
interface Row { key: string; path: string; value: string; comment: string }

function fakeInfisical(over: { connections?: any[]; syncs?: any[]; fail?: Record<string, [number, string]> } = {}) {
  const rows: Row[] = [
    { key: "OPENAI_KEY", path: "/openai", value: "sk-real-openai", comment: "hosts: api.openai.com" },
    { key: "GITHUB_TOKEN", path: "/github", value: "real-github-token", comment: "hosts: api.github.com" },
    { key: "STRIPE_KEY", path: "/pay/stripe", value: "real-stripe", comment: "hosts: api.stripe.com\napprove: writes" },
    { key: "NO_HOSTS", path: "/x", value: "real-nohosts", comment: "" },
    { key: "SLACK_BOT_TOKEN", path: "/slack", value: "real-slack", comment: "" },
    { key: "VERCEL_TOKEN", path: "/vercel", value: TOKEN, comment: "hosts: api.vercel.com" },
    { key: "PLACEHOLDER_TOKEN", path: "/cf", value: "REPLACE_ME", comment: "hosts: api.cloudflare.com" },
  ];
  const connections: any[] = over.connections ?? [], syncs: any[] = over.syncs ?? [];
  const writes: { path: string; method: string; body: any }[] = [];
  const real = globalThis.fetch;
  globalThis.fetch = (async (input: any, init?: any) => {
    const u = new URL(String(input)), method = (init?.method ?? "GET").toUpperCase(), p = u.pathname;
    const json = (v: unknown, status = 200) => new Response(JSON.stringify(v), { status });
    if (p.endsWith("/universal-auth/login")) return json({ accessToken: "t", expiresIn: 3600 });
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    if (method !== "GET") writes.push({ path: p, method, body });
    const f = over.fail?.[`${method} ${p}`];
    if (f) return json({ message: f[1] }, f[0]);
    if (p === "/api/v4/secrets") return json({ secrets: rows.map((r) => ({ secretKey: r.key, secretPath: r.path, secretComment: r.comment })) });
    if (p === "/api/v2/folders") return json({});
    if (p === "/api/v1/app-connections") return json({ appConnections: connections });
    if (p === "/api/v1/secret-syncs") return json({ secretSyncs: syncs });
    if (p.startsWith("/api/v1/app-connections/")) { const c = { id: `c${connections.length + 1}`, name: body.name, app: p.split("/").pop() }; connections.push(c); return json({ appConnection: c }); }
    if (p.startsWith("/api/v1/secret-syncs/")) {
      const s = { id: "s1", name: body.name, destination: p.split("/").pop(), folder: { path: body.secretPath }, environment: { slug: body.environment }, destinationConfig: body.destinationConfig, syncStatus: "running" };
      syncs.push(s); return json({ secretSync: s });
    }
    const key = decodeURIComponent(p.match(/^\/api\/v4\/secrets\/(.+)$/)?.[1] ?? "");
    const at = method === "GET" ? u.searchParams.get("secretPath") : body?.secretPath;
    const row = rows.find((r) => r.key === key && r.path === at);
    if (method === "POST" && key) { rows.push({ key, path: at, value: body.secretValue, comment: body.secretComment }); return json({ secret: {} }); }
    if (!row) return json({ message: "not found" }, 404);
    if (method === "PATCH") { row.value = body.secretValue; return json({ secret: {} }); }
    return json({ secret: { secretKey: key, secretComment: row.comment, ...(u.searchParams.get("viewSecretValue") === "true" ? { secretValue: row.value } : {}) } });
  }) as typeof fetch;
  return { rows, connections, syncs, writes, restore: () => { globalThis.fetch = real; } };
}

async function connect() {
  const kv = memoryKV();
  const env: any = {
    OAUTH_KV: kv, PUBLIC_URL: "https://omnigate.example", GOOGLE_CLIENT_ID: "x", GOOGLE_CLIENT_SECRET: "x", ALLOWED_EMAILS: "me@example.com",
    INFISICAL_HOST: "https://inf.example", INFISICAL_CLIENT_ID: "id", INFISICAL_CLIENT_SECRET: "cs", INFISICAL_PROJECT_ID: "p1", DEFAULT_ENVIRONMENT: "dev",
  };
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test", version: "1" });
  await createServer(env).connect(a as any);
  await client.connect(b);
  const raw = async (name: string, args: any) => {
    const r: any = await client.callTool({ name, arguments: args });
    return r.isError ? { error: r.content[0].text as string } : JSON.parse(r.content[0].text);
  };
  const call = (args: any) => raw("sync_secrets", args);
  // First call, the human's approval, then the identical call.
  const approved = async (args: any) => {
    const first = await call(args);
    assert.equal(first.approval_required, true, JSON.stringify(first));
    const key = `approval:${first.approval_id}`;
    kv.map.set(key, JSON.stringify({ ...JSON.parse(kv.map.get(key)!), status: "approved" }));
    return { page: first.action.join("\n") as string, result: await call({ ...args, approval_id: first.approval_id }) };
  };
  return { env, raw, call, approved, close: () => client.close() };
}

const vercel = { app: "prj_1", appName: "my-app", teamId: "team_1", env: "production" };

test("a new sync: nothing before approval, then references, a connection and the sync", async () => {
  const f = fakeInfisical(), c = await connect();
  try {
    const args = { action: "create", name: "my-app", platform: "vercel", destination: vercel, connection_secret: "VERCEL_TOKEN", secrets: [{ name: "OPENAI_KEY" }, { name: "STRIPE_KEY", as: "PAY_KEY" }] };
    const first = await c.call(args);
    assert.equal(first.approval_required, true);
    assert.equal(f.writes.length, 0);

    const { page, result } = await c.approved(args);
    assert.match(page, /\/openai\/OPENAI_KEY\n\/pay\/stripe\/STRIPE_KEY as PAY_KEY/);
    assert.match(page, /STRIPE_KEY normally needs your approval/);
    assert.equal(result.ok, true);
    const made = f.rows.filter((r) => r.path === "/omnigate-syncs/my-app").map((r) => [r.key, r.value]);
    assert.deepEqual(made, [["OPENAI_KEY", "${dev.openai.OPENAI_KEY}"], ["PAY_KEY", "${dev.pay.stripe.STRIPE_KEY}"]]);
    const conn = f.writes.find((w) => w.path === "/api/v1/app-connections/vercel")!.body;
    assert.deepEqual([conn.method, conn.credentials, conn.name], ["api-token", { apiToken: TOKEN }, "omnigate-vercel-vercel-token"]);
    const sync = f.writes.find((w) => w.path === "/api/v1/secret-syncs/vercel")!.body;
    assert.deepEqual(sync.syncOptions, { initialSyncBehavior: "overwrite-destination", disableSecretDeletion: true });
    assert.deepEqual(sync.destinationConfig, { scope: "project", ...vercel });
    assert.deepEqual([sync.secretPath, sync.connectionId, sync.isAutoSyncEnabled], ["/omnigate-syncs/my-app", "c1", true]);
    for (const secret of [TOKEN, "sk-real-openai", "real-stripe"]) assert.ok(!(page + JSON.stringify(result)).includes(secret));

    // The references stay out of the way of normal use.
    const names = (await c.raw("list_secrets", {})).secrets.map((s: any) => `${s.path}/${s.name}`);
    assert.ok(!names.some((n: string) => n.startsWith("/omnigate-syncs")));
    assert.deepEqual(await infisical.findSecretPaths(c.env, "OPENAI_KEY", { projectId: "p1", environment: "dev" }), ["/openai"]);
  } finally { f.restore(); await c.close(); }
});

test("adding a secret to an existing sync keeps its destination and connection", async () => {
  const f = fakeInfisical({ syncs: [{ id: "s1", name: "my-app", destination: "vercel", folder: { path: "/omnigate-syncs/my-app" }, environment: { slug: "dev" }, destinationConfig: { scope: "project", ...vercel } }] }), c = await connect();
  try {
    const { result } = await c.approved({ action: "create", name: "my-app", platform: "vercel", secrets: [{ name: "OPENAI_KEY" }] });
    assert.equal(result.result, "secrets added");
    assert.ok(!f.writes.some((w) => /secret-syncs|app-connections/.test(w.path)));
    assert.match((await c.call({ action: "create", name: "my-app", platform: "vercel", destination: { env: "preview" }, secrets: [{ name: "OPENAI_KEY" }] })).error, /already goes to/);
    assert.match((await c.call({ action: "create", name: "my-app", platform: "github", secrets: [{ name: "OPENAI_KEY" }] })).error, /already exists for vercel/);
  } finally { f.restore(); await c.close(); }
});

test("a sync made by hand is never taken over", async () => {
  const f = fakeInfisical({ syncs: [{ id: "s1", name: "hand-made", destination: "vercel", folder: { path: "/openai" }, environment: { slug: "dev" }, destinationConfig: vercel }] }), c = await connect();
  try {
    assert.match((await c.call({ action: "create", name: "hand-made", platform: "vercel", destination: vercel, secrets: [{ name: "OPENAI_KEY" }] })).error, /not made by this tool/);
  } finally { f.restore(); await c.close(); }
});

test("GitHub: repository scope by default, and GITHUB_ names must be renamed", async () => {
  const f = fakeInfisical({ connections: [{ id: "g1", name: "gh", app: "github" }] }), c = await connect();
  const base = { action: "create", name: "repo", platform: "github", destination: { owner: "me", repo: "app" } };
  try {
    assert.match((await c.call({ ...base, secrets: [{ name: "GITHUB_TOKEN" }] })).error, /GH_TOKEN/);
    const { result } = await c.approved({ ...base, secrets: [{ name: "GITHUB_TOKEN", as: "GH_TOKEN" }] });
    assert.deepEqual(result.names_on_platform, ["GH_TOKEN"]);
    const sync = f.writes.find((w) => w.path === "/api/v1/secret-syncs/github")!.body;
    assert.deepEqual([sync.destinationConfig, sync.connectionId], [{ scope: "repository", owner: "me", repo: "app" }, "g1"]);
  } finally { f.restore(); await c.close(); }
});

test("refusals: Slack settings, unknown secrets, no or several connections, placeholder tokens", async () => {
  const f = fakeInfisical({ connections: [{ id: "1", name: "one", app: "netlify" }, { id: "2", name: "two", app: "netlify" }] }), c = await connect();
  const error = async (a: any) => (await c.call({ action: "create", name: "n", platform: "vercel", destination: vercel, secrets: [{ name: "OPENAI_KEY" }], ...a })).error;
  try {
    assert.match(await error({ secrets: [{ name: "SLACK_BOT_TOKEN" }] }), /never sent/);
    assert.match(await error({ secrets: [{ name: "NOPE" }] }), /not found/);
    assert.match(await error({ secrets: [{ name: "OPENAI_KEY" }, { name: "STRIPE_KEY", as: "OPENAI_KEY" }] }), /both be called/);
    assert.match(await error({}), /not connected to vercel yet/);
    assert.match(await error({ platform: "netlify" }), /Several netlify connections exist \(one, two\)/);
    assert.match(await error({ platform: "cloudflare-workers", connection_secret: "PLACEHOLDER_TOKEN" }), /account_id/);
    assert.match(await error({ platform: "cloudflare-workers", connection_secret: "PLACEHOLDER_TOKEN", account_id: "a" }), /usable cloudflare token/);
    assert.match(await error({ platform: "render", connection_secret: "OPENAI_KEY" }), /connects it once in Infisical/);
    assert.match(await error({ destination: undefined, connection_secret: "VERCEL_TOKEN" }), /destination is required/);
    assert.equal(f.writes.length, 0);
  } finally { f.restore(); await c.close(); }
});

test("a secret without hosts is flagged to the human", async () => {
  const f = fakeInfisical({ connections: [{ id: "1", name: "v", app: "vercel" }] }), c = await connect();
  try {
    const r = await c.call({ action: "create", name: "n", platform: "vercel", destination: vercel, secrets: [{ name: "NO_HOSTS" }] });
    assert.match(r.action.join("\n"), /NO_HOSTS has no hosts line/);
  } finally { f.restore(); await c.close(); }
});

test("errors: missing rights are explained, and a token echoed by Infisical is redacted", async () => {
  const args = { action: "create", name: "n", platform: "vercel", destination: vercel, connection_secret: "VERCEL_TOKEN", secrets: [{ name: "OPENAI_KEY" }] };
  const c = await connect();
  let f = fakeInfisical({ fail: { "GET /api/v1/secret-syncs": [403, "no"] } });
  try { assert.match((await c.call({ action: "list" })).error, /Access Control > Machine Identities/); } finally { f.restore(); }
  f = fakeInfisical({ fail: { "POST /api/v1/app-connections/vercel": [400, `bad token ${TOKEN}`] } });
  try {
    const { result } = await c.approved(args);
    assert.match(result.error, /bad token \[REDACTED\]/);
  } finally { f.restore(); await c.close(); }
});

test("list shows syncs with status and connections", async () => {
  const f = fakeInfisical({ connections: [{ id: "1", name: "v", app: "vercel" }], syncs: [{ id: "s", name: "n", destination: "vercel", folder: { path: "/omnigate-syncs/n" }, environment: { slug: "dev" }, destinationConfig: vercel, syncStatus: "failed", lastSyncMessage: "nope" }] }), c = await connect();
  try {
    assert.deepEqual(await c.call({ action: "list" }), {
      syncs: [{ name: "n", platform: "vercel", path: "/omnigate-syncs/n", environment: "dev", destination: vercel, status: "failed", error: "nope" }],
      connections: [{ name: "v", app: "vercel" }],
    });
  } finally { f.restore(); await c.close(); }
});
