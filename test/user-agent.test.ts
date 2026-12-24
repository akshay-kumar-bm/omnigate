// GitHub answers 403 to any request without a User-Agent, and Workers' fetch adds none, so api_request sets one.
import { test } from "node:test";
import assert from "node:assert/strict";
import { prepareRequest } from "../src/api-call";
import { infisical } from "../src/infisical";

const env: any = { INFISICAL_PROJECT_ID: "p1", DEFAULT_ENVIRONMENT: "dev" };

async function sentAgent(headers?: Record<string, string>) {
  const real = infisical.getSecretValue;
  (infisical as any).getSecretValue = async () => ({ value: "a-token-value", comment: "hosts: api.github.com" });
  try { return (await prepareRequest(env, { url: "https://api.github.com/user", secret: "GITHUB_TOKEN", path: "/github", headers })).req.headers.get("user-agent"); }
  finally { (infisical as any).getSecretValue = real; }
}

test("a request without a User-Agent gets a default one", async () => {
  assert.equal(await sentAgent(), "omnigate");
});

test("the caller's own User-Agent is kept", async () => {
  assert.equal(await sentAgent({ "User-Agent": "my-app/1.0" }), "my-app/1.0");
});
