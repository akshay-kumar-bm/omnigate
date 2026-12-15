// Phone approvals (ntfy): a request is pushed with Approve / Reject buttons; a tap on a button URL decides it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { approvalWaitMs, awaitDecision, checkApproval, handleNtfyButton, requestApproval } from "../src/approvals";
import { ntfyMessage, parseButtonPath } from "../src/ntfy";
import { testEnv } from "./helpers";

const spec = { title: "DELETE api.github.com (destructive)", risk: "danger" as const, rows: [["Secret", "GITHUB_TOKEN"]] as [string, string][], headline: "Delete repository a/b" };
const args = { secret: "GITHUB_TOKEN", url: "https://api.github.com/repos/a/b", method: "DELETE" };
const TOPIC = "omnigate-test-topic-0123456789";
const phoneEnv = (extra: Record<string, unknown> = {}) =>
  testEnv({ SLACK_BOT_TOKEN: undefined, NTFY_TOPIC: TOPIC, NTFY_TOKEN: "tk_test", ...extra });

// A fake ntfy (and Slack) server that records what was published.
function fakeNtfy(status = 200) {
  const calls: { url: string; body: any; auth: string | null }[] = [];
  const original = globalThis.fetch;
  globalThis.fetch = (async (input: any, init?: any) => {
    const url = String(input);
    calls.push({ url, body: init?.body ? JSON.parse(String(init.body)) : null, auth: new Headers(init?.headers).get("authorization") });
    if (url.startsWith("https://slack.com/api/")) return new Response(JSON.stringify({ ok: true, ts: "1.000100" }), { headers: { "content-type": "application/json" } });
    return new Response("{}", { status });
  }) as typeof fetch;
  return { calls, restore: () => { globalThis.fetch = original; } };
}
const tap = (url: string, method = "POST") => new Request(url, { method });
const button = (msg: any, label: string) => msg.actions.find((a: any) => a.label === label)?.url as string | undefined;

test("request is pushed to the phone; Approve in the notification lets the waiting call through, once", async () => {
  const ntfy = fakeNtfy();
  try {
    const env = phoneEnv();
    assert.ok(approvalWaitMs(env) > 0, "a phone-only setup still waits for the tap");
    const r = await requestApproval(env, "api_request", args, spec);
    assert.equal(r.ntfy, "sent");
    assert.equal(r.notified, "phone");
    const pub = ntfy.calls.find((c) => c.url === "https://ntfy.sh/")!;
    assert.equal(pub.auth, "Bearer tk_test");
    assert.equal(pub.body.topic, TOPIC);
    assert.equal(pub.body.title, "Approve? DELETE api.github.com");
    assert.match(pub.body.message, /^Delete repository a\/b/);
    assert.ok(!JSON.stringify(pub.body).includes("tk_test"), "the token is never in the message");
    const approve = button(pub.body, "Approve")!;
    assert.ok(approve.startsWith(`https://omnigate.example/ntfy/${r.id}/approve/`));

    assert.equal((await handleNtfyButton(tap(approve, "GET"), env))!.status, 405, "a GET (link preview) decides nothing");
    assert.equal((await handleNtfyButton(tap(approve.replace(/\/[^/]+$/, "/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")), env))!.status, 404, "a wrong key decides nothing");
    assert.equal((await handleNtfyButton(tap(button(pub.body, "Reject")!.replace("/reject/", "/approve/")), env))!.status, 404, "the Reject key cannot approve");

    const waiting = awaitDecision(env, r.id, 2000);
    const res = await handleNtfyButton(tap(approve), env);
    assert.equal(res!.status, 200);
    assert.equal(await waiting, "approved");
    assert.equal((await handleNtfyButton(tap(approve), env))!.status, 409, "a second tap changes nothing");
    assert.deepEqual(await checkApproval(env, r.id, "api_request", args), { ok: true });
    assert.equal((await checkApproval(env, r.id, "api_request", args)).ok, false, "single use");
  } finally { ntfy.restore(); }
});

test("Reject in the notification stops it, and the Slack card is updated", async () => {
  const ntfy = fakeNtfy();
  try {
    const env = phoneEnv({ SLACK_BOT_TOKEN: "xoxb-test" });
    const r = await requestApproval(env, "api_request", args, spec);
    assert.equal(r.notified, "phone+slack");
    const pub = ntfy.calls.find((c) => c.url === "https://ntfy.sh/")!;
    const waiting = awaitDecision(env, r.id, 2000);
    assert.equal((await handleNtfyButton(tap(button(pub.body, "Reject")!), env))!.status, 200);
    assert.equal(await waiting, "rejected");
    assert.ok(ntfy.calls.some((c) => c.url.endsWith("/chat.update")), "Slack card shows the decision");
    const c = await checkApproval(env, r.id, "api_request", args);
    assert.equal(c.ok, false);
    assert.match((c as any).reason, /rejected/);
  } finally { ntfy.restore(); }
});

test("a request with a must-tick box gets no Approve button on the phone", async () => {
  const ntfy = fakeNtfy();
  try {
    const env = phoneEnv();
    const r = await requestApproval(env, "issue_temp_token", { minutes: 10 }, { title: "Give a token", risk: "token", rows: [], ack: "I give this token" });
    const pub = ntfy.calls.find((c) => c.url === "https://ntfy.sh/")!;
    assert.equal(button(pub.body, "Approve"), undefined);
    assert.ok(button(pub.body, "Reject"));
    assert.ok(button(pub.body, "Open to approve"));
    const forged = `https://omnigate.example/ntfy/${r.id}/approve/${"A".repeat(32)}`;
    assert.equal((await handleNtfyButton(tap(forged), env))!.status, 404);
  } finally { ntfy.restore(); }
});

test("no topic: nothing is pushed; a failed push is reported", async () => {
  const ntfy = fakeNtfy(500);
  try {
    const off = await requestApproval(testEnv({ SLACK_BOT_TOKEN: undefined }), "api_request", args, spec);
    assert.equal(off.ntfy, undefined);
    assert.equal(off.notified, undefined);
    const failed = await requestApproval(phoneEnv(), "api_request", args, spec);
    assert.equal(failed.ntfy, "failed");
    assert.equal(failed.notified, undefined);
  } finally { ntfy.restore(); }
});

test("button paths and message shape", () => {
  assert.deepEqual(parseButtonPath("/ntfy/abcdefghijklmnopqrst/approve/ABCDEFGHIJKLMNOPQRSTUVWX"), { id: "abcdefghijklmnopqrst", decision: "approved", key: "ABCDEFGHIJKLMNOPQRSTUVWX" });
  assert.equal(parseButtonPath("/ntfy/abc/approve/x"), null);
  assert.equal(parseButtonPath("/ntfy/abcdefghijklmnopqrst/delete/ABCDEFGHIJKLMNOPQRSTUVWX"), null);
  const m = ntfyMessage({ NTFY_TOPIC: "t", NTFY_SERVER: "javascript:alert(1)" }, { id: "x", summary: ["DELETE a"], title: "DELETE a (destructive)" }, "https://w/approve/x", (d) => `https://w/${d}`);
  assert.deepEqual(m.actions.map((a: any) => a.label), ["Approve", "Reject", "Details"]);
  assert.equal(m.priority, 5);
});
