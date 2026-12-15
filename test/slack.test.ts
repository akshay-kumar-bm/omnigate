import { test } from "node:test";
import assert from "node:assert/strict";
import { ackTicked, approvalBlocks, fallbackText, approverIds, slackConfigured, verifySlackSignature, APPROVE, REJECT, ACK } from "../src/slack";
import { pressPayload, slackRequest, SIGNING_SECRET, testEnv } from "./helpers";

const record = {
  id: "abcdefghijklmnopqrst", tool: "api_request", title: "DELETE api.github.com (destructive)", risk: "danger" as const,
  rows: [["Secret", "GITHUB_TOKEN"], ["URL", "https://api.github.com/repos/a/b"], ["Why", "<!channel> <https://evil|click>", "warn"]] as any,
  summary: [], headline: "Delete repository a/b", body: "{\"very\":\"secret body\"}", bodyBytes: 22, created: Date.now(),
};

test("signature: valid, wrong secret, tampered body, stale timestamp", async () => {
  const req = await slackRequest({ type: "block_actions" });
  const body = await req.clone().text();
  const ts = req.headers.get("x-slack-request-timestamp");
  const sig = req.headers.get("x-slack-signature");
  assert.equal(await verifySlackSignature(SIGNING_SECRET, ts, body, sig), true);
  assert.equal(await verifySlackSignature("other", ts, body, sig), false);
  assert.equal(await verifySlackSignature(SIGNING_SECRET, ts, `${body}x`, sig), false);
  assert.equal(await verifySlackSignature(SIGNING_SECRET, ts, body, null), false);
  const old = await slackRequest({ type: "block_actions" }, { ts: Math.floor(Date.now() / 1000) - 600 });
  assert.equal(await verifySlackSignature(SIGNING_SECRET, old.headers.get("x-slack-request-timestamp"), await old.text(), old.headers.get("x-slack-signature")), false);
});

test("config: needs token, signing secret, channel and at least one valid approver id", () => {
  assert.equal(slackConfigured(testEnv()), true);
  assert.equal(slackConfigured(testEnv({ SLACK_APPROVER_IDS: "" })), false);
  assert.equal(slackConfigured(testEnv({ SLACK_APPROVER_IDS: "akshay, not-an-id" })), false);
  assert.equal(slackConfigured(testEnv({ SLACK_SIGNING_SECRET: undefined })), false);
  assert.deepEqual(approverIds(testEnv({ SLACK_APPROVER_IDS: " U01ABC ,W02XYZ,bad" })), ["U01ABC", "W02XYZ"]);
});

test("card: approve and reject buttons carry the id; user text is plain_text; no request body", () => {
  const blocks = approvalBlocks(record as any, "https://omnigate.example/approve/abcdefghijklmnopqrst");
  const json = JSON.stringify(blocks);
  assert.ok(!json.includes("secret body"), "request body must not be posted to Slack");
  const actions = blocks.find((b) => b.type === "actions");
  assert.deepEqual(actions.elements.map((e: any) => [e.action_id, e.value]), [[APPROVE, record.id], [REJECT, record.id]]);
  assert.equal(actions.elements[0].style, "danger");
  assert.ok(actions.elements[0].confirm, "destructive approvals ask Slack to confirm");
  const fields = blocks.filter((b) => b.fields).flatMap((b) => b.fields);
  assert.ok(fields.length > 0);
  assert.ok(!fields.some((f: any) => /<[!@#]|<https?:/.test(f.text)), "row text is escaped, so it cannot ping or link");
  assert.ok(fields.some((f: any) => f.text.includes("&lt;!channel&gt;")));
  for (const b of blocks) if (b.type === "header") assert.ok(b.text.text.length <= 150);
});

test("card: a must-tick request gets a checkbox; ackTicked reads it from the payload state", () => {
  const blocks = approvalBlocks({ ...record, risk: "token", ack: "Yes, give the assistant a token." } as any, "https://x");
  assert.ok(JSON.stringify(blocks).includes(ACK));
  assert.equal(ackTicked(pressPayload(APPROVE, record.id, { ack: true })), true);
  assert.equal(ackTicked(pressPayload(APPROVE, record.id)), false);
  assert.equal(ackTicked({}), false);
});

test("card: @-mentions the approvers so Slack pings them; bad ids are dropped", () => {
  const blocks = approvalBlocks(record as any, "https://x", ["U01ABC", "<!channel>"]);
  const mentions = blocks.filter((b) => b.type === "section" && b.text?.type === "mrkdwn" && b.text.text.includes("<@"));
  assert.equal(mentions.length, 1);
  assert.ok(mentions[0].text.text.startsWith("<@U01ABC> Claude is waiting for your OK"));
  assert.ok(!JSON.stringify(approvalBlocks(record as any, "https://x")).includes("<@"), "no mention without approver ids");
});

test("card: friendly header and notification text", () => {
  const blocks = approvalBlocks(record as any, "https://x", ["U01ABC"]);
  assert.equal(blocks[0].text.text, "🔴 DELETE api.github.com");
  assert.ok(blocks[1].text.text.includes("It can't be undone."));
  assert.equal(fallbackText(record as any, ["U01ABC"]), "<@U01ABC> Approve? DELETE api.github.com: Delete repository a/b");
});
