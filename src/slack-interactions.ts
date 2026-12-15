// POST /slack/interactions: Slack calls this when someone presses a button on an approval card.
// Checks, in order: Slack's request signature (signing secret, max 5 minutes old), that it came from the approval
// channel, that the presser is one of SLACK_APPROVER_IDS, and (for requests with a must-tick box) that the box is
// ticked. Then it records the decision and updates the card. It never runs the action itself: the waiting tool call
// (or the assistant's repeat call with approval_id) does, through the usual checkApproval.
import { approvalUrl, decide, peekApproval, syncCard } from "./approvals";
import { ACK, APPROVE, REJECT, DETAILS, ackTicked, approvalChannel, approverIds, decidedBlocks, signingSecret, slackConfigured, updateCard, verifySlackSignature } from "./slack";
import { loadSlackSettings } from "./slack-secrets";
import type { Env } from "./server";

export const SLACK_PATH = "/slack/interactions";
const MAX_BODY = 64 * 1024;

const ephemeral = (text: string) =>
  new Response(JSON.stringify({ response_type: "ephemeral", replace_original: false, text }), { headers: { "content-type": "application/json" } });
const empty = () => new Response(null, { status: 200 });

export async function handleSlackInteraction(req: Request, env: Env, ctx?: ExecutionContext): Promise<Response | null> {
  const url = new URL(req.url);
  if (url.pathname !== SLACK_PATH) return null;
  if (req.method !== "POST") return new Response("Method not allowed", { status: 405 });
  await loadSlackSettings(env);
  if (!slackConfigured(env)) return new Response("Slack approvals are not set up", { status: 404 });
  if (Number(req.headers.get("content-length") ?? 0) > MAX_BODY) return new Response("Too large", { status: 413 });
  const body = await req.text();
  if (body.length > MAX_BODY) return new Response("Too large", { status: 413 });
  const verify = () => verifySlackSignature(signingSecret(env)!, req.headers.get("x-slack-request-timestamp"), body, req.headers.get("x-slack-signature"));
  // A rotated signing secret in Infisical is picked up here (reloads are limited to one a minute).
  if (!(await verify()) && !((await loadSlackSettings(env, { refresh: true })) && slackConfigured(env) && (await verify()))) {
    return new Response("Bad signature", { status: 401 });
  }

  let payload: any;
  try { payload = JSON.parse(new URLSearchParams(body).get("payload") ?? ""); } catch { return new Response("Bad payload", { status: 400 }); }
  if (payload?.type !== "block_actions" || !Array.isArray(payload.actions)) return empty();
  const action = payload.actions[0] ?? {};
  // Ticking the box and the "Full details" link also arrive here; only the two buttons decide anything.
  if (action.action_id === ACK || action.action_id === DETAILS) return empty();
  if (action.action_id !== APPROVE && action.action_id !== REJECT) return empty();

  const channel = String(payload.channel?.id ?? payload.container?.channel_id ?? "");
  if (channel !== approvalChannel(env)) return ephemeral("Approvals only count in the Omnigate approval channel.");
  const userId = String(payload.user?.id ?? "");
  if (!approverIds(env).includes(userId)) return ephemeral("You are not allowed to approve Omnigate actions. Nothing changed.");

  const id = String(action.value ?? "");
  const decision = action.action_id === APPROVE ? "approved" : "rejected";
  const ts = String(payload.container?.message_ts ?? payload.message?.ts ?? "");

  // A must-tick box (tokens, gateway, set_secret) is enforced here, from the message's own state.
  if (decision === "approved") {
    const peek = await peekApproval(env, id);
    if (peek?.ack && !ackTicked(payload)) return ephemeral("Tick the confirmation box first. Nothing was approved.");
  }

  const d = await decide(env, id, decision, `slack:${userId}`);
  let update: Promise<void> | undefined;
  if (d.ok && ts) {
    update = Promise.all([
      updateCard(env, channel, ts, `Omnigate approval ${decision}`, decidedBlocks(d.record, approvalUrl(env, d.record.id), decision, userId)),
      // The DMs sent for the same request stop asking for a reply.
      syncCard(env, d.record, decision, "", true),
    ]).then(() => undefined);
  } else if (!d.ok && d.reason === "gone" && ts) {
    // Expired or used: take the buttons off so nobody presses them again. (A decided card was updated when decided.)
    update = updateCard(env, channel, ts, "Omnigate approval expired", [{ type: "section", text: { type: "mrkdwn", text: "⌛ This approval expired or was already used. Nothing changed." } }]);
  }
  if (update) { if (ctx) ctx.waitUntil(update); else await update; }
  if (!d.ok) return ephemeral(d.reason === "gone" ? "This approval expired or was already used. Ask the assistant to start the action again." : "This approval was already decided. Nothing changed.");
  return empty();
}
