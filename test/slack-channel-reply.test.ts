// Approving by writing "ok" / "no" in the approval channel (a plain message, or a reply in the card's thread).
import { test } from "node:test";
import assert from "node:assert/strict";
import { awaitDecision, checkApproval, requestApproval } from "../src/approvals";
import { handleSlackEvent } from "../src/slack-events";
import { parseReply } from "../src/slack-reply";
import { CHANNEL, channelReply, fakeSlack, slackEventRequest, testEnv } from "./helpers";

const spec = { title: "DELETE api.github.com (destructive)", risk: "danger" as const, rows: [["Secret", "GITHUB_TOKEN"]] as [string, string][], headline: "Delete repository a/b" };
const args = { secret: "GITHUB_TOKEN", url: "https://api.github.com/repos/a/b", method: "DELETE" };
const send = async (env: any, payload: unknown) => handleSlackEvent(await slackEventRequest(payload), env);
const cardTs = async (env: any, id: string) => JSON.parse((await env.OAUTH_KV.get(`approval:${id}`))!).slack.ts as string;
const posts = (slack: ReturnType<typeof fakeSlack>) => slack.calls.filter((c) => c.url.endsWith("/chat.postMessage") && c.body.channel === CHANNEL);

test("parseReply: short clear answers only", () => {
  for (const t of ["ok", "OK", "Ok.", "yes!", "👍", "approve", "haan", " do  it "]) assert.equal(parseReply(t), "approved", t);
  for (const t of ["no", "No.", "reject", "👎", "don't", "stop"]) assert.equal(parseReply(t), "rejected", t);
  for (const t of ["ok but not that one", "maybe", "", "why?", "no idea"]) assert.equal(parseReply(t), null, t);
});

test("url_verification echoes the challenge; other paths are not handled", async () => {
  const env = testEnv();
  const res = await handleSlackEvent(await slackEventRequest({ type: "url_verification", challenge: "abc" }), env);
  assert.deepEqual(await res!.json(), { challenge: "abc" });
  assert.equal(await handleSlackEvent(new Request("https://omnigate.example/mcp"), env), null);
});

test("no DMs: one card that @-mentions the approver", async () => {
  const slack = fakeSlack();
  try {
    await requestApproval(testEnv(), "api_request", args, spec);
    assert.equal(slack.calls.filter((c) => c.url.endsWith("/conversations.open")).length, 0);
    assert.ok(JSON.stringify(posts(slack)[0].body).includes("<@U0AKSHAY>"));
  } finally { slack.restore(); }
});

test("a DM to the bot is ignored", async () => {
  const slack = fakeSlack();
  try {
    const env = testEnv();
    const r = await requestApproval(env, "api_request", args, spec);
    await send(env, { type: "event_callback", event: { type: "message", channel_type: "im", channel: "D0DM", user: "U0AKSHAY", text: "ok", ts: "2000.1" } });
    assert.equal(await awaitDecision(env, r.id, 0), "pending");
  } finally { slack.restore(); }
});

test("the card says you can reply ok", async () => {
  const slack = fakeSlack();
  try {
    await requestApproval(testEnv(), "api_request", args, spec);
    assert.match(JSON.stringify(posts(slack)[0].body.blocks), /reply \*ok\* here/);
  } finally { slack.restore(); }
});

test("ok in the channel approves the waiting card, once; the card shows it", async () => {
  const slack = fakeSlack();
  try {
    const env = testEnv();
    const r = await requestApproval(env, "api_request", args, spec);
    const waiting = awaitDecision(env, r.id, 2000);
    assert.equal((await send(env, channelReply("Ok")))!.status, 200);
    assert.equal(await waiting, "approved");
    assert.ok(slack.calls.some((c) => c.url.endsWith("/chat.update") && c.body.channel === CHANNEL && /Approved/.test(JSON.stringify(c.body.blocks))));
    assert.deepEqual(await checkApproval(env, r.id, "api_request", args), { ok: true });
    assert.equal((await checkApproval(env, r.id, "api_request", args)).ok, false);
  } finally { slack.restore(); }
});

test("no in the card's thread rejects; works in a public channel too", async () => {
  const slack = fakeSlack();
  try {
    const env = testEnv();
    const r = await requestApproval(env, "api_request", args, spec);
    await send(env, channelReply("no", { thread_ts: await cardTs(env, r.id), type: "channel" }));
    assert.equal(await awaitDecision(env, r.id, 10), "rejected");
  } finally { slack.restore(); }
});

test("ignored: chatter, other people, other channels; chatter gets no answer", async () => {
  const slack = fakeSlack();
  try {
    const env = testEnv();
    const r = await requestApproval(env, "api_request", args, spec);
    const before = posts(slack).length;
    await send(env, channelReply("looks fine to me"));
    await send(env, channelReply("ok", { user: "U0SOMEONE" }));
    await send(env, channelReply("ok", { channel: "C0OTHER" }));
    assert.equal(await awaitDecision(env, r.id, 10), "pending");
    assert.equal(posts(slack).length, before, "nothing posted for chatter");
  } finally { slack.restore(); }
});

test("a must-tick request needs the card; the hint goes in its thread", async () => {
  const slack = fakeSlack();
  try {
    const env = testEnv();
    const r = await requestApproval(env, "issue_temp_token", { ttl: 600 }, { ...spec, ack: "I understand" } as any);
    await send(env, channelReply("ok"));
    assert.equal(await awaitDecision(env, r.id, 10), "pending");
    const ts = await cardTs(env, r.id);
    assert.ok(posts(slack).some((c) => /confirmation box/.test(c.body.text ?? "") && c.body.thread_ts === ts), "hint in the card's thread");
  } finally { slack.restore(); }
});

test("two waiting: a plain ok answers the newest and says the older one still waits; a thread reply answers that one", async () => {
  const slack = fakeSlack();
  try {
    const env = testEnv();
    const a = await requestApproval(env, "api_request", args, spec);
    const b = await requestApproval(env, "api_request", { ...args, url: "https://api.github.com/repos/a/c" }, spec);
    await send(env, channelReply("ok"));
    assert.equal(await awaitDecision(env, b.id, 10), "approved");
    assert.equal(await awaitDecision(env, a.id, 10), "pending");
    assert.ok(posts(slack).some((c) => /older request is still waiting/.test(c.body.text ?? "")));
    await send(env, channelReply("ok", { thread_ts: await cardTs(env, a.id) }));
    assert.equal(await awaitDecision(env, a.id, 10), "approved");
  } finally { slack.restore(); }
});
