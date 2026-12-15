import { test } from "node:test";
import assert from "node:assert/strict";
import { approvalChannel, approverIds, botToken, signingSecret, slackConfigured } from "../src/slack";
import { loadSlackSettings, resetSlackSettingsCache } from "../src/slack-secrets";

const infEnv = { INFISICAL_HOST: "https://inf.example", INFISICAL_CLIENT_ID: "id", INFISICAL_CLIENT_SECRET: "cs", INFISICAL_PROJECT_ID: "p1", DEFAULT_ENVIRONMENT: "dev" };
const stored: Record<string, string> = {
  SLACK_BOT_TOKEN: "xoxb-test", SLACK_SIGNING_SECRET: "sign-test", SLACK_APPROVAL_CHANNEL: "C0TEST", SLACK_APPROVER_IDS: "U0TEST", OTHER: "x",
};

function fakeInfisical(values: Record<string, string>, log: string[]) {
  const real = globalThis.fetch;
  globalThis.fetch = (async (input: any) => {
    const u = new URL(String(input));
    log.push(u.pathname + (u.searchParams.get("secretPath") ? ` ${u.searchParams.get("secretPath")} ${u.searchParams.get("environment")}` : ""));
    if (u.pathname.endsWith("/login")) return new Response(JSON.stringify({ accessToken: "t", expiresIn: 3600 }));
    if (u.pathname === "/api/v4/secrets") return new Response(JSON.stringify({ secrets: Object.entries(values).map(([secretKey, secretValue]) => ({ secretKey, secretValue })) }));
    return new Response("{}", { status: 404 });
  }) as typeof fetch;
  return () => { globalThis.fetch = real; };
}

test("slack settings load from Infisical /slack in one read, and are cached", async () => {
  resetSlackSettingsCache();
  const log: string[] = [];
  const restore = fakeInfisical(stored, log);
  try {
    const env: any = { ...infEnv };
    assert.equal(slackConfigured(env), false);
    assert.equal(await loadSlackSettings(env), true);
    assert.equal(slackConfigured(env), true);
    assert.equal(botToken(env), "xoxb-test");
    assert.equal(signingSecret(env), "sign-test");
    assert.equal(approvalChannel(env), "C0TEST");
    assert.deepEqual(approverIds(env), ["U0TEST"]);
    assert.deepEqual(log.filter((l) => l.startsWith("/api/v4")), ["/api/v4/secrets /slack dev"]);
    assert.equal(await loadSlackSettings(env), false, "cached: no second read");
    assert.equal(await loadSlackSettings(env, { refresh: true }), false, "refresh is limited to once a minute");
    // A Worker variable of the same name wins over Infisical.
    assert.equal(approvalChannel({ ...env, SLACK_APPROVAL_CHANNEL: "C0OVERRIDE" }), "C0OVERRIDE");
  } finally { restore(); resetSlackSettingsCache(); }
});

test("slack settings: nothing read when the Worker has all four, or Infisical is not configured; failures never throw", async () => {
  resetSlackSettingsCache();
  const log: string[] = [];
  const restore = fakeInfisical(stored, log);
  try {
    assert.equal(await loadSlackSettings({ ...infEnv, ...stored } as any), false);
    assert.equal(await loadSlackSettings({ INFISICAL_HOST: "https://inf.example" } as any), false);
    assert.equal(log.length, 0);
  } finally { restore(); }
  const real = globalThis.fetch;
  globalThis.fetch = (async () => { throw new Error("network down"); }) as typeof fetch;
  try {
    const env: any = { ...infEnv };
    assert.equal(await loadSlackSettings(env), true);
    assert.equal(slackConfigured(env), false, "no settings: Slack approvals stay off, the web link still works");
  } finally { globalThis.fetch = real; resetSlackSettingsCache(); }
});

test("slack settings: an incomplete folder leaves Slack off", async () => {
  resetSlackSettingsCache();
  const restore = fakeInfisical({ SLACK_BOT_TOKEN: "xoxb-test" }, []);
  try {
    const env: any = { ...infEnv };
    await loadSlackSettings(env);
    assert.equal(slackConfigured(env), false);
  } finally { restore(); resetSlackSettingsCache(); }
});
