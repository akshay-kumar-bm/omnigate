// ask: lines on a secret: the named calls always need approval, for that secret only, and nothing gets around them.
import { test } from "node:test";
import assert from "node:assert/strict";
import { askRule, awsAskRule, commentPolicy, parseAsk, stripHostsLines, writeAllowed } from "../src/hosts";
import { approvalNeed } from "../src/policy";
import { applySetSecret, planSetSecret } from "../src/set-secret";

const env: any = { INFISICAL_HOST: "https://inf.example", INFISICAL_CLIENT_ID: "id", INFISICAL_CLIENT_SECRET: "cs", INFISICAL_PROJECT_ID: "p1", DEFAULT_ENVIRONMENT: "dev" };
const RULE = "POST api.github.com/repos/*/*/issues";

async function withSecret(comment: string, fn: (row: { comment: string }) => Promise<void>) {
  const row = { comment }, real = globalThis.fetch;
  globalThis.fetch = (async (input: any, init?: any) => {
    const u = new URL(String(input)), json = (v: unknown) => new Response(JSON.stringify(v));
    if (u.pathname.endsWith("/login")) return json({ accessToken: "t", expiresIn: 3600 });
    if (init?.method === "PATCH") { const b = JSON.parse(init.body); assert.equal("secretValue" in b, false); row.comment = b.secretComment; return json({ secret: {} }); }
    const s = { secretKey: "GITHUB_TOKEN", secretPath: "/github", secretValue: "real-token-value", secretComment: row.comment };
    return json(u.pathname === "/api/v4/secrets" ? { secrets: [s] } : { secret: s });
  }) as typeof fetch;
  try { await fn(row); } finally { globalThis.fetch = real; }
}
const need = (method: string, path: string) => approvalNeed(env, { method, url: `https://api.github.com${path}`, secret: "GITHUB_TOKEN" } as any);

test("an ask rule needs approval without approve:, and only for the call it names", async () => {
  await withSecret(`hosts: api.github.com\nask: ${RULE}`, async () => {
    const n = await need("POST", "/repos/a/b/issues");
    assert.match(n?.why ?? "", /always asks before POST api\.github\.com/);
    assert.equal(n?.destructive, false);
    assert.equal(await need("GET", "/repos/a/b/issues"), null);
    assert.equal(await need("POST", "/repos/a/b/issues/1/comments"), null);
  });
});

test("ask wins over allow", async () => {
  await withSecret(`hosts: api.github.com\napprove: writes\nallow: ${RULE}\nask: ${RULE}`, async () => {
    assert.match((await need("POST", "/repos/a/b/issues"))?.why ?? "", /always asks/);
  });
});

test("odd spellings of the URL do not get around an ask rule, and allow stays strict", () => {
  const p = commentPolicy(`ask: POST api.github.com/user/repos\nallow: POST api.github.com/user/repos`);
  for (const path of ["/user/repos", "/user/repos/", "//user//repos", "/USER/repos", "/user/%72epos", "/user%2Frepos"]) assert.ok(askRule(p, "POST", new URL(`https://api.github.com${path}`)), path);
  assert.equal(writeAllowed(p, "POST", new URL("https://api.github.com/USER/repos")), false);
  assert.equal(askRule(p, "POST", new URL("https://api.example.com/user/repos")), undefined);
  assert.ok(askRule(commentPolicy("ask: GET a.example.com/x"), "HEAD", new URL("https://a.example.com/x")));
  assert.ok(awsAskRule(commentPolicy("ask: aws ec2:Run*"), "ec2", "RunInstances"));
});

test("an unreadable ask line fails closed, and ask lines are not part of the note", () => {
  assert.equal(parseAsk("create repos"), null);
  assert.equal(commentPolicy("ask: create repos").approveWrites, true);
  assert.equal(commentPolicy(`ask: ${RULE}`).approveWrites, false);
  assert.equal(stripHostsLines(`hosts: a.com\nask: ${RULE}\nmy note`), "my note");
});

test("set_secret adds, keeps and removes ask rules without touching the value", async () => {
  await withSecret("hosts: api.github.com\nmy note", async (row) => {
    const run = async (args: any) => { const p = await planSetSecret(env, { name: "GITHUB_TOKEN", ...args }); return { p, r: await applySetSecret(env, { name: "GITHUB_TOKEN", ...args }, p) as any }; };
    const added = await run({ ask: [RULE] });
    assert.equal(row.comment, `hosts: api.github.com\nask: ${RULE}\nmy note`);
    assert.deepEqual(added.r.ask, [RULE]);
    assert.equal(added.p.spec.risk, "write");
    await run({ note: "other" });
    assert.equal(row.comment, `hosts: api.github.com\nask: ${RULE}\nother`);
    const removed = await run({ ask: [] });
    assert.equal(row.comment, "hosts: api.github.com\nother");
    assert.equal(removed.p.spec.risk, "danger");
    assert.ok(removed.p.spec.rows!.some((r) => r[0] === "No longer asks" && r[2] === "warn"));
    await assert.rejects(planSetSecret(env, { name: "GITHUB_TOKEN", ask: ["create repos"] } as any), /Invalid ask rule/);
    await assert.rejects(planSetSecret(env, { name: "GITHUB_TOKEN", note: `ask: ${RULE}` } as any), /note must not contain/);
  });
});
