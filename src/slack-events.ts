// POST /slack/events: Slack's Events API. Used for one thing: an approver answering an approval DM with "ok" or "no"
// (from the phone notification's Reply box, or in Slack). Checks, in order: Slack's request signature, that it is a
// plain human message in a DM (not a bot, not an edit), that the sender is one of SLACK_APPROVER_IDS, and that a
// pending approval was sent to that very DM and user. Then it records the decision like a button press and updates the
// card and the DMs. It never runs the action itself: the waiting tool call does, through the usual checkApproval.
//
// Which request a reply answers: a reply in a request's thread answers that request; a plain reply answers the newest
// pending request sent to that DM (older ones were marked "replaced", so the last message in the DM is the one asking).
import { decide, pendingInDm, postDm, syncCard } from "./approvals";
import { parseReply } from "./slack-dm";
import { approverIds, signingSecret, slackConfigured, verifySlackSignature } from "./slack";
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
  if (ev.type !== "message" || ev.channel_type !== "im" || ev.subtype || ev.bot_id) return ok();
  const user = String(ev.user ?? "");
  const channel = String(ev.channel ?? "");
  if (!user || !channel || !approverIds(env).includes(user)) return ok();

  // Slack wants an answer within 3 seconds, so the work goes on after the response.
  const work = answerReply(env, channel, user, String(ev.text ?? ""), ev.thread_ts ? String(ev.thread_ts) : undefined);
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
