// The body of an api_request answer: up to 5,000,000 characters, and never a piece of the credential.
import { test } from "node:test";
import assert from "node:assert/strict";
import { callApi } from "../src/api-call";
import { infisical } from "../src/infisical";

const env: any = { INFISICAL_HOST: "https://inf.example", INFISICAL_CLIENT_ID: "id", INFISICAL_CLIENT_SECRET: "cs", INFISICAL_PROJECT_ID: "p1", DEFAULT_ENVIRONMENT: "dev" };
const SECRET = "super-secret-value";

async function call(body: string): Promise<any> {
  const real = { fetch: globalThis.fetch, get: infisical.getSecretValue };
  (infisical as any).getSecretValue = async () => ({ value: SECRET, comment: "hosts: api.example.com" });
  globalThis.fetch = (async () => new Response(body, { headers: { "content-type": "text/plain" } })) as typeof fetch;
  try { return await callApi(env, { url: "https://api.example.com/x", secret: "KEY", path: "/x" }); }
  finally { globalThis.fetch = real.fetch; (infisical as any).getSecretValue = real.get; }
}

test("a body well over the old 60,000 limit comes back whole", async () => {
  const r = await call("a".repeat(2_000_000));
  assert.equal(r.body.length, 2_000_000);
  assert.equal(r.truncated, false);
});

test("the body is cut at 5,000,000 characters", async () => {
  const r = await call("a".repeat(5_000_100));
  assert.equal(r.body.length, 5_000_000);
  assert.equal(r.truncated, true);
});

test("a credential across the cut is redacted, not shown in part", async () => {
  const r = await call("a".repeat(4_999_990) + SECRET + "b".repeat(100));
  assert.ok(!r.body.includes(SECRET.slice(0, 6)), r.body.slice(-20));
});
