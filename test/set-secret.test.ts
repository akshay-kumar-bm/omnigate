// set_secret must change only what was asked: a settings change (hosts, approval, allow, note) keeps the stored value,
// for every secret type, and a placeholder value ("REPLACE_ME", "<token>") is refused instead of overwriting a real one.
import { test } from "node:test";
import assert from "node:assert/strict";
import { applySetSecret, looksLikePlaceholder, planSetSecret } from "../src/set-secret";

const env: any = { INFISICAL_HOST: "https://inf.example", INFISICAL_CLIENT_ID: "id", INFISICAL_CLIENT_SECRET: "cs", INFISICAL_PROJECT_ID: "p1", DEFAULT_ENVIRONMENT: "dev" };

interface Row { path: string; value: string; comment: string }

// An in-memory Infisical: the index, one-secret reads (comment only), create and update.
function fakeInfisical(rows: Record<string, Row>) {
  const writes: { method: string; name: string; body: any }[] = [];
  const real = globalThis.fetch;
  globalThis.fetch = (async (input: any, init?: any) => {
    const u = new URL(String(input));
    const method = (init?.method ?? "GET").toUpperCase();
    const json = (v: unknown, status = 200) => new Response(JSON.stringify(v), { status });
    if (u.pathname.endsWith("/login")) return json({ accessToken: "t", expiresIn: 3600 });
    if (u.pathname === "/api/v4/secrets") return json({ secrets: Object.entries(rows).map(([secretKey, r]) => ({ secretKey, secretPath: r.path })) });
    const m = u.pathname.match(/^\/api\/v4\/secrets\/(.+)$/);
    if (m) {
      const name = decodeURIComponent(m[1]);
      if (method === "GET") {
        const r = rows[name];
        if (!r || r.path !== u.searchParams.get("secretPath")) return json({ message: "not found" }, 404);
        return json({ secret: { secretKey: name, secretComment: r.comment } });
      }
      const body = JSON.parse(String(init.body));
      writes.push({ method, name, body });
      if (method === "PATCH") {
        const r = rows[name];
        if ("secretValue" in body) r.value = body.secretValue;
        if ("secretComment" in body) r.comment = body.secretComment;
        return json({ secret: {} });
      }
      if (method === "POST") { rows[name] = { path: body.secretPath, value: body.secretValue, comment: body.secretComment }; return json({ secret: {} }); }
    }
    return json({ message: "unexpected" }, 500);
  }) as typeof fetch;
  return { writes, restore: () => { globalThis.fetch = real; } };
}

const github = (): Record<string, Row> => ({
  GITHUB_TOKEN: { path: "/github", value: "ghp_realTokenValue1234567890", comment: "hosts: api.github.com" },
  PROD_AWS: { path: "/aws", value: JSON.stringify({ access_key_id: "AKIAREAL", secret_access_key: "realsecret" }), comment: "hosts: sts.amazonaws.com\napprove: writes" },
  GOOGLE_OAUTH: { path: "/google", value: JSON.stringify({ client_id: "c", refresh_token: "r", token_url: "https://oauth2.googleapis.com/token" }), comment: "hosts: oauth2.googleapis.com\nGoogle account" },
});

async function run(rows: Record<string, Row>, args: any) {
  const plan = await planSetSecret(env, args);
  return { plan, result: await applySetSecret(env, args, plan) };
}

test("changing hosts keeps the stored token and sends no value to Infisical", async () => {
  const rows = github();
  const f = fakeInfisical(rows);
  try {
    const { plan, result } = await run(rows, { name: "GITHUB_TOKEN", hosts: ["api.github.com", "uploads.github.com"] });
    assert.equal(rows.GITHUB_TOKEN.value, "ghp_realTokenValue1234567890");
    assert.equal(rows.GITHUB_TOKEN.comment, "hosts: api.github.com, uploads.github.com");
    assert.equal(f.writes.length, 1);
    assert.equal("secretValue" in f.writes[0].body, false);
    assert.equal(result.value_changed, false);
    assert.equal((result as any).value_kept, true);
    const valueRow = plan.spec.rows.find((r) => r[0] === "Value")!;
    assert.match(valueRow[1], /kept/);
  } finally { f.restore(); }
});

test("changing the approval policy keeps the token, hosts and note", async () => {
  const rows = github();
  rows.GITHUB_TOKEN.comment = "hosts: api.github.com\nmy personal token";
  const f = fakeInfisical(rows);
  try {
    await run(rows, { name: "GITHUB_TOKEN", approval: "writes", allow: ["POST api.github.com/repos/*/*/issues"] });
    assert.equal(rows.GITHUB_TOKEN.value, "ghp_realTokenValue1234567890");
    assert.equal(rows.GITHUB_TOKEN.comment, "hosts: api.github.com\napprove: writes\nallow: POST api.github.com/repos/*/*/issues\nmy personal token");
  } finally { f.restore(); }
});

test("a settings change on an aws or oauth2 secret keeps its keys, even when type is passed", async () => {
  const rows = github();
  const awsBefore = rows.PROD_AWS.value, googleBefore = rows.GOOGLE_OAUTH.value;
  const f = fakeInfisical(rows);
  try {
    await run(rows, { name: "PROD_AWS", type: "aws", approval: "all" });
    await run(rows, { name: "GOOGLE_OAUTH", type: "oauth2_refresh", note: "new note" });
    assert.equal(rows.PROD_AWS.value, awsBefore);
    assert.equal(rows.PROD_AWS.comment, "hosts: sts.amazonaws.com\napprove: all");
    assert.equal(rows.GOOGLE_OAUTH.value, googleBefore);
    assert.equal(rows.GOOGLE_OAUTH.comment, "hosts: oauth2.googleapis.com\nnew note");
    assert.ok(f.writes.every((w) => !("secretValue" in w.body)));
  } finally { f.restore(); }
});

test("a placeholder value is refused and the stored token is untouched", async () => {
  const rows = github();
  const f = fakeInfisical(rows);
  try {
    for (const v of ["REPLACE_ME", "replace-me", "<token>", "{{GITHUB_TOKEN}}", "unchanged", "***", "your_token_here", "PLACEHOLDER"]) {
      await assert.rejects(planSetSecret(env, { name: "GITHUB_TOKEN", value: v, hosts: ["api.github.com"] } as any), /placeholder/, v);
    }
    await assert.rejects(planSetSecret(env, { name: "PROD_AWS", aws: { access_key_id: "AKIAREAL", secret_access_key: "REPLACE_ME" } } as any), /aws\.secret_access_key looks like a placeholder/);
    await assert.rejects(planSetSecret(env, { name: "NEW_ONE", path: "/new", value: "REPLACE_ME", hosts: ["api.example.com"] } as any), /placeholder/);
    assert.equal(rows.GITHUB_TOKEN.value, "ghp_realTokenValue1234567890");
    assert.equal(f.writes.length, 0);
  } finally { f.restore(); }
});

test("a real new value still replaces the old one, with a warning on the approval page", async () => {
  const rows = github();
  const f = fakeInfisical(rows);
  try {
    const { plan, result } = await run(rows, { name: "GITHUB_TOKEN", value: "github_pat_11ABCDEFG0123456789_newRealValue" });
    assert.equal(rows.GITHUB_TOKEN.value, "github_pat_11ABCDEFG0123456789_newRealValue");
    assert.equal(rows.GITHUB_TOKEN.comment, "hosts: api.github.com");
    assert.equal(result.value_changed, true);
    const valueRow = plan.spec.rows.find((r) => r[0] === "Value")!;
    assert.match(valueRow[1], /REPLACED/);
    assert.equal(valueRow[2], "warn");
    assert.equal(plan.spec.risk, "danger");
  } finally { f.restore(); }
});

test("a wrong folder points to the real one instead of asking for a value", async () => {
  const rows = github();
  const f = fakeInfisical(rows);
  try {
    await assert.rejects(planSetSecret(env, { name: "GITHUB_TOKEN", path: "/", hosts: ["api.github.com"] } as any), /exists in \/github/);
    assert.equal(f.writes.length, 0);
  } finally { f.restore(); }
});

test("placeholder detection does not flag real-looking credentials", () => {
  for (const v of ["ghp_realTokenValue1234567890", "github_pat_11ABCDEFG0123456789_x", "sk-proj-abc123DEF456", "xoxb-123-456-abc", "re_AbCdEf123456", "user:pass", "AKIAIOSFODNN7EXAMPLE", "secret_tokenvalue_9f8e7d"]) {
    assert.equal(looksLikePlaceholder(v), false, v);
  }
  for (const v of ["REPLACE_ME", "ReplaceMe", "CHANGE_ME", "<your-token>", "[API_KEY]", "xxxx", "...", "TODO", "your-api-key", "paste token here", "insert_token", "", "  "]) {
    assert.equal(looksLikePlaceholder(v), true, JSON.stringify(v));
  }
});
