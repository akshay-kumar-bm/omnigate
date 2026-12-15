// POST /slack/events: Slack's Events API. Used for one thing: an approver answering an approval with "ok" or "no",
// either in the approval channel (a plain message, or a reply in a card's thread) or, with SLACK_APPROVAL_DM=on, in
// the approval DM (e.g. from the phone notification's Reply box). Checks, in order: Slack's request signature, that it
// is a plain human message (not a bot, not an edit) in the approval channel or a DM, that the sender is one of
// SLACK_APPROVER_IDS, and that a pending approval was posted there. Then it records the decision like a button press
// and updates the card (and DMs). It never runs the action itself: the waiting tool call does, through checkApproval.
//
// Which request a reply answers: a reply in a card's (or DM's) thread answers that request; a plain message answers
// the newest pending request there. In the channel, other chatter is ignored; only a clear ok / no counts.
import { decide, pendingInChannel, pendingInDm, postDm, syncCard } from "./approvals";
import { parseReply } from "./slack-dm";
import { approvalChannel, approverIds, signingSecret, slackConfigured, verifySlackSignature } from "./slack";
import { loadSlackSettings } from "./slack-secrets";
import type { Env } from "./server";

export const SLACK_EVENTS_PATH = "/slack/events";
const MAX_BODY = 64 * 1024;
const ok = () => new Response(null, { status: 200 });

export async function handleSlackEvent(req: Request, env: Env, ctx?: ExecutionContext): Promise<Response | null> {
  const url = new URL(req.url);
  if (url.pathname !== SLACK_EVENTS_PATH) return null;
  if (req.method !== "POST") return new Response("Method not allowed", { status: 405 });
  await loadSlackSettings(env);
  if (!slackConfigured(env)) return new Response("Slack approvals are not set up", { status: 404 });
  if (Number(req.headers.get("content-length") ?? 0) > MAX_BODY) return new Response("Too large", { status: 413 });
  const body = await req.text();
  if (body.length > MAX_BODY) return new Response("Too large", { status: 413 });
  const verify = () => verifySlackSignature(signingSecret(env)!, req.headers.get("x-slack-request-timestamp"), body, req.headers.get("x-slack-signature"));
  if (!(await verify()) && !((await loadSlackSettings(env, { refresh: true })) && slackConfigured(env) && (await verify()))) {
    return new Response("Bad signature", { status: 401 });
  }

  let payload: any;
  try { payload = JSON.parse(body); } catch { return new Response("Bad payload", { status: 400 }); }
  // Slack checks the Request URL once when it is saved.
  if (payload?.type === "url_verification") {
    return new Response(JSON.stringify({ challenge: String(payload.challenge ?? "") }), { headers: { "content-type": "application/json" } });
  }
  // A retry means our first answer was slow; the first delivery is already being handled.
  if (req.headers.get("x-slack-retry-num")) return ok();
  if (payload?.type !== "event_callback") return ok();
  const ev = payload.event ?? {};
  if (ev.type !== "message" || ev.subtype || ev.bot_id) return ok();
  const user = String(ev.user ?? "");
  const channel = String(ev.channel ?? "");
  if (!user || !channel || !approverIds(env).includes(user)) return ok();
  const inChannel = channel === approvalChannel(env) && (ev.channel_type === "channel" || ev.channel_type === "group");
  if (!inChannel && ev.channel_type !== "im") return ok();

  // Slack wants an answer within 3 seconds, so the work goes on after the response.
  const threadTs = ev.thread_ts ? String(ev.thread_ts) : undefined;
  const text = String(ev.text ?? "");
  const work = inChannel ? answerChannelReply(env, channel, user, text, threadTs) : answerReply(env, channel, user, text, threadTs);
  if (ctx) ctx.waitUntil(work); else await work;
  return ok();
}

async function answerReply(env: Env, channel: string, user: string, text: string, threadTs?: string): Promise<void> {
  try {
    const decision = parseReply(text);
    const pending = await pendingInDm(env, channel, user);
    const target = threadTs ? pending.find((r) => r.dms?.some((d) => d.channel === channel && d.ts === threadTs)) : pending[0];
    if (!target) {
      // Chatting with the bot when nothing waits gets a short note, not silence.
      if (decision || threadTs) await postDm(env, channel, "Nothing is waiting for your approval right now.", threadTs);
      return;
    }
    if (!decision) {
      await postDm(env, channel, "Reply *ok* to approve or *no* to reject. Nothing changed.", threadTs);
      return;
    }
    if (decision === "approved" && target.ack) {
      await postDm(env, channel, "This one needs the confirmation box, so approve it on the card in the approval channel. Nothing was approved.", threadTs);
      return;
    }
    const d = await decide(env, target.id, decision, `slack:${user}`);
    if (!d.ok) {
      await postDm(env, channel, d.reason === "gone" ? "That approval expired or was already used. Nothing changed." : "That approval was already decided. Nothing changed.", threadTs);
      return;
    }
    // The card and every DM for this request now show the decision (the DM text is the confirmation).
    await syncCard(env, d.record, decision, "", false, user);
  } catch (e) {
    console.error("slack DM reply not handled", (e as Error)?.name ?? "error");
  }
}

// "ok" / "no" in the approval channel. Hints go in the card's thread, never to the channel at large.
async function answerChannelReply(env: Env, channel: string, user: string, text: string, threadTs?: string): Promise<void> {
  try {
    const decision = parseReply(text);
    // Ordinary chatter in the channel is left alone; a message in a card's thread that isn't a clear answer gets a hint.
    if (!decision && !threadTs) return;
    const pending = await pendingInChannel(env, channel);
    const target = threadTs ? pending.find((r) => r.slack?.ts === threadTs) : pending[0];
    if (!target) {
      if (decision) await postDm(env, channel, "Nothing is waiting for your approval right now. Nothing changed.", threadTs);
      return;
    }
    const where = target.slack!.ts;
    if (!decision) {
      await postDm(env, channel, "Reply *ok* to approve or *no* to reject. Nothing changed.", where);
      return;
    }
    if (decision === "approved" && target.ack) {
      await postDm(env, channel, "This one needs the confirmation box: tick it and press the button on the card. Nothing was approved.", where);
      return;
    }
    const d = await decide(env, target.id, decision, `slack:${user}`);
    if (!d.ok) {
      await postDm(env, channel, d.reason === "gone" ? "That approval expired or was already used. Nothing changed." : "That approval was already decided. Nothing changed.", where);
      return;
    }
    await syncCard(env, d.record, decision, "", false, user);
    // A plain message answered the newest card; say so on any older one still waiting, so nobody assumes it was covered.
    const older = threadTs ? [] : pending.slice(1);
    if (older.length) await postDm(env, channel, `${decision === "approved" ? "Approved" : "Rejected"} the newest request only. ${older.length === 1 ? "One older request is" : `${older.length} older requests are`} still waiting: reply *ok* in its thread or use its buttons.`);
  } catch (e) {
    console.error("slack channel reply not handled", (e as Error)?.name ?? "error");
  }
}
