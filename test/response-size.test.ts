// The body of an api_request answer: 60,000 characters by default, more with max_chars, and never a piece of the credential.
import { test } from "node:test";
import assert from "node:assert/strict";
import { callApi } from "../src/api-call";
import { apiRequestSchema } from "../src/api-schema";
import { infisical } from "../src/infisical";

const env: any = { INFISICAL_HOST: "https://inf.example", INFISICAL_CLIENT_ID: "id", INFISICAL_CLIENT_SECRET: "cs", INFISICAL_PROJECT_ID: "p1", DEFAULT_ENVIRONMENT: "dev" };
const SECRET = "super-secret-value";

async function call(body: string, extra: Record<string, unknown> = {}): Promise<any> {
  const real = { fetch: globalThis.fetch, get: infisical.getSecretValue };
  (infisical as any).getSecretValue = async () => ({ value: SECRET, comment: "hosts: api.example.com" });
  globalThis.fetch = (async () => new Response(body, { headers: { "content-type": "text/plain" } })) as typeof fetch;
  try { return await callApi(env, { url: "https://api.example.com/x", secret: "KEY", path: "/x", ...extra }); }
  finally { globalThis.fetch = real.fetch; (infisical as any).getSecretValue = real.get; }
}

test("the body is cut at 60,000 characters by default", async () => {
  const r = await call("a".repeat(200_000));
  assert.equal(r.body.length, 60_000);
  assert.equal(r.truncated, true);
});

test("max_chars returns a longer body whole", async () => {
  const r = await call("a".repeat(200_000), { max_chars: 1_000_000 });
  assert.equal(r.body.length, 200_000);
  assert.equal(r.truncated, false);
});

test("max_chars can also ask for less, and never for more than 5,000,000", async () => {
  assert.equal((await call("a".repeat(5_000), { max_chars: 1_000 })).body.length, 1_000);
  assert.equal((await call("a".repeat(5_000_100), { max_chars: 9_000_000 })).body.length, 5_000_000);
  const args = { url: "https://api.example.com/x", secret: "KEY" };
  assert.equal(apiRequestSchema.safeParse({ ...args, max_chars: 5_000_000 }).success, true);
  assert.equal(apiRequestSchema.safeParse({ ...args, max_chars: 5_000_001 }).success, false);
});

test("a credential across the cut is redacted, not shown in part", async () => {
  const r = await call("a".repeat(990) + SECRET + "b".repeat(100), { max_chars: 1_000 });
  assert.ok(!r.body.includes(SECRET.slice(0, 6)), r.body.slice(-20));
});
