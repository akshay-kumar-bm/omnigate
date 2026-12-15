// Approving by replying "ok" / "no" to the approval DM (the phone notification's Reply box), end to end against a
// fake Slack API: the DM goes out, a signed message.im event arrives, and the waiting call sees the decision.
import { test } from "node:test";
import assert from "node:assert/strict";
import { awaitDecision, checkApproval, requestApproval } from "../src/approvals";
import { handleSlackEvent } from "../src/slack-events";
import { handleSlackInteraction } from "../src/slack-interactions";
import { dmText, parseReply } from "../src/slack-dm";
import { APPROVE } from "../src/slack";
import { DM, dmReply, fakeSlack, pressPayload, slackEventRequest, slackRequest, testEnv } from "./helpers";

const spec = { title: "DELETE api.github.com (destructive)", risk: "danger" as const, rows: [["Secret", "GITHUB_TOKEN"]] as [string, string][], headline: "Delete repository a/b" };
const args = { secret: "GITHUB_TOKEN", url: "https://api.github.com/repos/a/b", method: "DELETE" };
const posts = (slack: ReturnType<typeof fakeSlack>, channel: string) => slack.calls.filter((c) => c.url.endsWith("/chat.postMessage") && c.body.channel === channel);

test("parseReply: short clear answers only", () => {
  for (const t of ["ok", "OK", "Ok.", "yes!", "👍", "approve", "haan", " do  it "]) assert.equal(parseReply(t), "approved", t);
  for (const t of ["no", "No.", "reject", "👎", "don't", "stop"]) assert.equal(parseReply(t), "rejected", t);
  for (const t of ["ok but not that one", "maybe", "", "why?", "no idea"]) assert.equal(parseReply(t), null, t);
});

test("DM text: the first line carries the question; user text cannot ping or link", () => {
  const t = dmText({ ...spec, id: "x", headline: "Delete <@U1> <!channel>" } as any, "https://omnigate.example/approve/x");
  assert.ok(t.startsWith("Approve? DELETE api.github.com: Delete &lt;@U1&gt; &lt;!channel&gt;"));
  assert.match(t, /Reply \*ok\* to approve or \*no\* to reject/);
});

test("with SLACK_APPROVAL_DM=on a request DMs the approver; the channel card then has no @-mention", async () => {
  const slack = fakeSlack();
  try {
    const r = await requestApproval(testEnv({ SLACK_APPROVAL_DM: "on" }), "api_request", args, spec);
    assert.equal(r.slack, "sent");
    assert.equal(posts(slack, DM).length, 1);
    assert.match(posts(slack, DM)[0].body.text, /^Approve\? DELETE api\.github\.com: Delete repository a\/b/);
    assert.ok(!JSON.stringify(posts(slack, "C0APPROVALS")[0].body).includes("<@"), "no double ping");
  } finally { slack.restore(); }
});

test("without the DM scopes the channel card still @-mentions, as before", async () => {
  const slack = fakeSlack({ dms: false });
  try {
    const r = await requestApproval(testEnv({ SLACK_APPROVAL_DM: "on" }), "api_request", args, spec);
    assert.equal(r.slack, "sent");
    assert.equal(posts(slack, DM).length, 0);
    assert.ok(JSON.stringify(posts(slack, "C0APPROVALS")[0].body).includes("<@U0AKSHAY>"));
  } finally { slack.restore(); }
});

test("reply ok: the waiting call goes through, once; card and DM are updated", async () => {
  const slack = fakeSlack();
  try {
    const env = testEnv({ SLACK_APPROVAL_DM: "on" });
    const r = await requestApproval(env, "api_request", args, spec);
    const waiting = awaitDecision(env, r.id, 2000);
    const res = await handleSlackEvent(await slackEventRequest(dmReply("ok")), env);
    assert.equal(res!.status, 200);
    assert.equal(await waiting, "approved");
    const updates = slack.calls.filter((c) => c.url.endsWith("/chat.update"));
    assert.ok(updates.some((c) => c.body.channel === DM && /Approved/.test(c.body.text)), "DM shows the decision");
    assert.ok(updates.some((c) => c.body.channel === "C0APPROVALS"), "card shows the decision");
    assert.deepEqual(await checkApproval(env, r.id, "api_request", args), { ok: true });
    assert.equal((await checkApproval(env, r.id, "api_request", args)).ok, false, "single use");
  } finally { slack.restore(); }
});

test("reply no rejects", async () => {
  const slack = fakeSlack();
  try {
    const env = testEnv({ SLACK_APPROVAL_DM: "on" });
    const r = await requestApproval(env, "api_request", args, spec);
    await handleSlackEvent(await slackEventRequest(dmReply("No")), env);
    assert.equal(await awaitDecision(env, r.id, 10), "rejected");
  } finally { slack.restore(); }
});

test("ignored: other users, bot messages, other DMs, retries, unclear text; bad signature is 401", async () => {
  const slack = fakeSlack();
  try {
    const env = testEnv({ SLACK_APPROVAL_DM: "on" });
    const r = await requestApproval(env, "api_request", args, spec);
    await handleSlackEvent(await slackEventRequest(dmReply("ok", { user: "U0SOMEONE" })), env);
    await handleSlackEvent(await slackEventRequest(dmReply("ok", { bot: true })), env);
    await handleSlackEvent(await slackEventRequest(dmReply("ok", { channel: "D0OTHER" })), env);
    await handleSlackEvent(await slackEventRequest(dmReply("ok"), { retry: true }), env);
    await handleSlackEvent(await slackEventRequest(dmReply("hmm ok later")), env);
    assert.equal((await handleSlackEvent(await slackEventRequest(dmReply("ok"), { secret: "wrong" }), env))!.status, 401);
    assert.equal(await awaitDecision(env, r.id, 10), "pending");
    assert.ok(posts(slack, DM).some((c) => /Nothing changed/.test(c.body.text)), "unclear text gets a hint");
  } finally { slack.restore(); }
});

test("a must-tick request cannot be approved by reply, only rejected", async () => {
  const slack = fakeSlack();
  try {
    const env = testEnv({ SLACK_APPROVAL_DM: "on" });
    const r = await requestApproval(env, "issue_temp_token", { ttl: 600 }, { ...spec, ack: "I understand" } as any);
    await handleSlackEvent(await slackEventRequest(dmReply("ok")), env);
    assert.equal(await awaitDecision(env, r.id, 10), "pending");
    await handleSlackEvent(await slackEventRequest(dmReply("no")), env);
    assert.equal(await awaitDecision(env, r.id, 10), "rejected");
  } finally { slack.restore(); }
});

test("two waiting: a plain reply answers the newest; a thread reply answers that one", async () => {
  const slack = fakeSlack();
  try {
    const env = testEnv({ SLACK_APPROVAL_DM: "on" });
    const a = await requestApproval(env, "api_request", args, spec);
    const b = await requestApproval(env, "api_request", { ...args, url: "https://api.github.com/repos/a/c" }, spec);
    assert.ok(slack.calls.some((c) => c.url.endsWith("/chat.update") && c.body.channel === DM && /newer request/.test(c.body.text)), "older DM marked");
    await handleSlackEvent(await slackEventRequest(dmReply("ok")), env);
    assert.equal(await awaitDecision(env, b.id, 10), "approved");
    assert.equal(await awaitDecision(env, a.id, 10), "pending");
    const aDm = JSON.parse((await env.OAUTH_KV.get(`approval:${a.id}`))!).dms[0];
    await handleSlackEvent(await slackEventRequest(dmReply("no", { thread_ts: aDm.ts })), env);
    assert.equal(await awaitDecision(env, a.id, 10), "rejected");
  } finally { slack.restore(); }
});

test("a button press also updates the DM", async () => {
  const slack = fakeSlack();
  try {
    const env = testEnv({ SLACK_APPROVAL_DM: "on" });
    const r = await requestApproval(env, "api_request", args, spec);
    await handleSlackInteraction(await slackRequest(pressPayload(APPROVE, r.id)), env);
    assert.ok(slack.calls.some((c) => c.url.endsWith("/chat.update") && c.body.channel === DM && /Approved/.test(c.body.text)));
  } finally { slack.restore(); }
});

test("url_verification echoes the challenge; other paths are not handled", async () => {
  const env = testEnv({ SLACK_APPROVAL_DM: "on" });
  const res = await handleSlackEvent(await slackEventRequest({ type: "url_verification", challenge: "abc" }), env);
  assert.deepEqual(await res!.json(), { challenge: "abc" });
  assert.equal(await handleSlackEvent(new Request("https://omnigate.example/mcp"), env), null);
});

test("DMs are off by default: the card @-mentions instead", async () => {
  const slack = fakeSlack();
  try {
    await requestApproval(testEnv(), "api_request", args, spec);
    assert.equal(slack.calls.filter((c) => c.url.endsWith("/conversations.open")).length, 0);
    assert.ok(JSON.stringify(posts(slack, "C0APPROVALS")[0].body).includes("<@U0AKSHAY>"));
  } finally { slack.restore(); }
});
