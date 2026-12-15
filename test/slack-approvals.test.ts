// End to end without Slack or Cloudflare: request an approval (card posted to a fake Slack), press a button
// (a signed interaction request), and check what the waiting call and checkApproval see.
import { test } from "node:test";
import assert from "node:assert/strict";
import { approvalWaitMs, awaitDecision, checkApproval, handleApprovalRequest, requestApproval } from "../src/approvals";
import { handleSlackInteraction } from "../src/slack-interactions";
import { APPROVE, REJECT } from "../src/slack";
import { fakeSlack, pressPayload, slackRequest, testEnv } from "./helpers";

const spec = { title: "DELETE api.github.com (destructive)", risk: "danger" as const, rows: [["Secret", "GITHUB_TOKEN"]] as [string, string][], headline: "Delete repository a/b" };
const args = { secret: "GITHUB_TOKEN", url: "https://api.github.com/repos/a/b", method: "DELETE" };

test("request posts a card; approve in Slack lets the waiting call through, once", async () => {
  const slack = fakeSlack();
  try {
    const env = testEnv();
    const r = await requestApproval(env, "api_request", args, spec);
    assert.equal(r.slack, "sent");
    const post = slack.calls.find((c) => c.url.endsWith("/chat.postMessage") && c.body.channel === "C0APPROVALS")!;
    assert.equal(post.body.channel, "C0APPROVALS");
    assert.equal(post.auth, "Bearer xoxb-test");

    const waiting = awaitDecision(env, r.id, 2000);
    const res = await handleSlackInteraction(await slackRequest(pressPayload(APPROVE, r.id)), env);
    assert.equal(res!.status, 200);
    assert.equal(await waiting, "approved");
    assert.ok(slack.calls.some((c) => c.url.endsWith("/chat.update")), "card updated after the press");

    assert.deepEqual(await checkApproval(env, r.id, "api_request", args), { ok: true });
    assert.equal((await checkApproval(env, r.id, "api_request", args)).ok, false, "single use");
  } finally { slack.restore(); }
});

test("an approval is bound to the exact action", async () => {
  const slack = fakeSlack();
  try {
    const env = testEnv();
    const r = await requestApproval(env, "api_request", args, spec);
    await handleSlackInteraction(await slackRequest(pressPayload(APPROVE, r.id)), env);
    const other = await checkApproval(env, r.id, "api_request", { ...args, url: "https://api.github.com/repos/a/c" });
    assert.equal(other.ok, false);
  } finally { slack.restore(); }
});

test("reject in Slack: the waiting call learns it was rejected", async () => {
  const slack = fakeSlack();
  try {
    const env = testEnv();
    const r = await requestApproval(env, "api_request", args, spec);
    const waiting = awaitDecision(env, r.id, 2000);
    await handleSlackInteraction(await slackRequest(pressPayload(REJECT, r.id)), env);
    assert.equal(await waiting, "rejected");
    const c = await checkApproval(env, r.id, "api_request", args);
    assert.equal(c.ok, false);
    assert.match((c as any).reason, /rejected/);
  } finally { slack.restore(); }
});

test("only listed approvers, in the approval channel, with a valid signature", async () => {
  const slack = fakeSlack();
  try {
    const env = testEnv();
    const r = await requestApproval(env, "api_request", args, spec);
    const stranger = await handleSlackInteraction(await slackRequest(pressPayload(APPROVE, r.id, { user: "U0SOMEONE" })), env);
    assert.match(await stranger!.text(), /not allowed/);
    const elsewhere = await handleSlackInteraction(await slackRequest(pressPayload(APPROVE, r.id, { channel: "C0OTHER" })), env);
    assert.match(await elsewhere!.text(), /approval channel/);
    const forged = await handleSlackInteraction(await slackRequest(pressPayload(APPROVE, r.id), { secret: "wrong" }), env);
    assert.equal(forged!.status, 401);
    assert.equal(await awaitDecision(env, r.id, 10), "pending", "still pending after all three");
  } finally { slack.restore(); }
});

test("a must-tick request is not approved until the box is ticked", async () => {
  const slack = fakeSlack();
  try {
    const env = testEnv();
    const r = await requestApproval(env, "issue_temp_token", { minutes: 30 }, { ...spec, risk: "token", ack: "Yes, give the assistant a token." });
    const unticked = await handleSlackInteraction(await slackRequest(pressPayload(APPROVE, r.id)), env);
    assert.match(await unticked!.text(), /Tick the confirmation box/);
    assert.equal(await awaitDecision(env, r.id, 10), "pending");
    await handleSlackInteraction(await slackRequest(pressPayload(APPROVE, r.id, { ack: true })), env);
    assert.equal(await awaitDecision(env, r.id, 10), "approved");
  } finally { slack.restore(); }
});

test("a second press does not change the first decision", async () => {
  const slack = fakeSlack();
  try {
    const env = testEnv();
    const r = await requestApproval(env, "api_request", args, spec);
    await handleSlackInteraction(await slackRequest(pressPayload(REJECT, r.id)), env);
    const again = await handleSlackInteraction(await slackRequest(pressPayload(APPROVE, r.id)), env);
    assert.match(await again!.text(), /already decided/);
    assert.equal(await awaitDecision(env, r.id, 10), "rejected");
  } finally { slack.restore(); }
});

test("without Slack settings nothing is posted, nobody waits, and the route is off", async () => {
  const slack = fakeSlack();
  try {
    const env = testEnv({ SLACK_BOT_TOKEN: undefined });
    const r = await requestApproval(env, "api_request", args, spec);
    assert.equal(r.slack, undefined);
    assert.equal(slack.calls.length, 0);
    assert.equal(approvalWaitMs(env), 0);
    const res = await handleSlackInteraction(await slackRequest(pressPayload(APPROVE, r.id)), env);
    assert.equal(res!.status, 404);
  } finally { slack.restore(); }
});

test("a Slack outage does not break the approval: the web link still works", async () => {
  const original = globalThis.fetch;
  globalThis.fetch = (async () => { throw new Error("network down"); }) as typeof fetch;
  try {
    const env = testEnv();
    const r = await requestApproval(env, "api_request", args, spec);
    assert.equal(r.slack, "failed");
    assert.match(r.url, /\/approve\//);
  } finally { globalThis.fetch = original; }
});

test("APPROVAL_WAIT_SECONDS: default 45, clamped to 0..120", () => {
  assert.equal(approvalWaitMs(testEnv({ APPROVAL_WAIT_SECONDS: undefined })), 45_000);
  assert.equal(approvalWaitMs(testEnv({ APPROVAL_WAIT_SECONDS: "0" })), 0);
  assert.equal(approvalWaitMs(testEnv({ APPROVAL_WAIT_SECONDS: "999" })), 120_000);
});

test("other paths are not handled by the Slack route", async () => {
  const env = testEnv();
  assert.equal(await handleSlackInteraction(new Request("https://omnigate.example/mcp"), env), null);
  assert.equal(await handleApprovalRequest(new Request("https://omnigate.example/mcp"), env), null);
});
