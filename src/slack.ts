// Slack approvals: every approval request is also posted to one Slack channel as a card with Approve / Reject
// buttons. Pressing a button calls /slack/interactions (slack-interactions.ts), which checks Slack's signature and
// that the presser is an allowed approver, then records the decision. A tool call that is waiting on the approval
// (see awaitDecision in approvals.ts) then carries on by itself.
//
// Pure helpers only (no Cloudflare imports), so they run under Node in the tests.

export interface SlackEnv {
  SLACK_BOT_TOKEN?: string;        // xoxb-..., scope chat:write (Worker secret)
  SLACK_SIGNING_SECRET?: string;   // the Slack app's signing secret (Worker secret)
  SLACK_APPROVAL_CHANNEL?: string; // channel id (C...), where cards are posted and the only channel whose buttons count
  SLACK_APPROVER_IDS?: string;     // comma-separated Slack user ids (U...) allowed to press Approve / Reject
}

// The parts of an approval record a card needs (approvals.ts ApprovalRecord is a superset).
export interface CardRecord {
  id: string;
  tool: string;
  title?: string;
  risk?: "danger" | "token" | "write";
  rows?: ([string, string] | [string, string, "warn"])[];
  summary: string[];
  ack?: string;
  button?: string;
  headline?: string;
  bodyBytes?: number;
  table?: { caption: string };
  created: number;
}

export const APPROVE = "omnigate_approve";
export const REJECT = "omnigate_reject";
export const ACK = "omnigate_ack";
export const DETAILS = "omnigate_details";

export const slackConfigured = (env: SlackEnv) =>
  !!(env.SLACK_BOT_TOKEN && env.SLACK_SIGNING_SECRET && env.SLACK_APPROVAL_CHANNEL && approverIds(env).length);

export const approverIds = (env: SlackEnv) =>
  (env.SLACK_APPROVER_IDS ?? "").split(",").map((s) => s.trim()).filter((s) => /^[UW][A-Z0-9]{2,}$/.test(s));

const cut = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const plain = (text: string, n = 3000) => ({ type: "plain_text" as const, text: cut(text || " ", n), emoji: false });

// ---- Request signature (https://api.slack.com/authentication/verifying-requests-from-slack) ----------------------
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");

function sameString(a: string, b: string) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

export async function verifySlackSignature(signingSecret: string, timestamp: string | null, body: string, signature: string | null, nowMs = Date.now()): Promise<boolean> {
  if (!signingSecret || !timestamp || !signature || !/^\d{1,12}$/.test(timestamp)) return false;
  if (Math.abs(nowMs / 1000 - Number(timestamp)) > 300) return false; // older than 5 minutes: possible replay
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(signingSecret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`v0:${timestamp}:${body}`));
  return sameString(`v0=${hex(mac)}`, signature);
}

// ---- Cards -------------------------------------------------------------------------------------------------------
const rowsOf = (r: CardRecord) =>
  r.rows ?? r.summary.map((l) => { const i = l.indexOf(": "); return (i > 0 ? [l.slice(0, i), l.slice(i + 2)] : ["", l]) as [string, string]; });

const EYEBROW = { danger: "Destructive action", token: "Token request", write: "Write request" } as const;

// What the card shows about the action: never a request body or secret value, only the same rows the web page shows,
// each cut short. All user-controlled text goes in plain_text, so it cannot mention people or make links.
function detailBlocks(r: CardRecord, approveUrl: string): any[] {
  const risk = r.risk ?? "danger";
  const blocks: any[] = [
    { type: "header", text: plain(`${risk === "danger" ? "⚠️ " : ""}${r.title ?? "Approve this action?"}`, 150) },
    { type: "context", elements: [plain(`${EYEBROW[risk]} · ${r.tool}`, 300)] },
  ];
  if (r.headline && r.headline !== r.title) blocks.push({ type: "section", text: plain(r.headline, 1000) });
  const rows = rowsOf(r);
  for (let i = 0; i < rows.length && i < 20; i += 10) {
    blocks.push({ type: "section", fields: rows.slice(i, i + 10).map((x) => plain(`${x[2] === "warn" ? "⚠️ " : ""}${x[0] ? `${x[0]}: ` : ""}${x[1]}`, 500)) });
  }
  const more = [rows.length > 20 ? `${rows.length - 20} more lines` : "", r.table ? r.table.caption : "", r.bodyBytes ? `request body ${(r.bodyBytes / 1024).toFixed(1)} KB` : ""].filter(Boolean);
  blocks.push({
    type: "context",
    elements: [{ type: "mrkdwn", text: `${more.length ? `${cut(more.join(" · ").replace(/[&<>]/g, ""), 300)} · ` : ""}<${approveUrl}|Full details> · expires <!date^${Math.floor((r.created + 15 * 60_000) / 1000)}^{time}|in 15 minutes> · works once` }],
  });
  return blocks;
}

// `mention`: approver user ids to @-mention, so Slack pings them even when the channel is muted for bot messages.
export function approvalBlocks(r: CardRecord, approveUrl: string, mention: string[] = []): any[] {
  const risk = r.risk ?? "danger";
  const blocks = detailBlocks(r, approveUrl);
  const ids = mention.filter((id) => /^[UW][A-Z0-9]{2,}$/.test(id));
  if (ids.length) blocks.splice(1, 0, { type: "section", text: { type: "mrkdwn", text: `${ids.map((id) => `<@${id}>`).join(" ")} your approval is needed` } });
  if (r.ack) {
    // Enforced by the server: Approve is refused unless this box is ticked in the message's state.
    blocks.push(
      { type: "section", text: plain(r.ack, 1000) },
      { type: "actions", block_id: `ack_${r.id}`, elements: [{ type: "checkboxes", action_id: ACK, options: [{ text: plain("Tick to confirm the line above", 75), value: "on" }] }] },
    );
  }
  const approve: any = {
    type: "button", action_id: APPROVE, value: r.id, style: risk === "danger" ? "danger" : "primary",
    text: plain(r.button ?? (r.ack ? "Give token" : "Approve"), 75),
  };
  if (risk !== "write") {
    approve.confirm = {
      title: plain("Are you sure?", 100),
      text: plain(risk === "token" ? "Whoever holds the token can use it until it expires." : "This change can't be undone.", 300),
      confirm: plain(approve.text.text, 30), deny: plain("Cancel", 30), style: risk === "danger" ? "danger" : "primary",
    };
  }
  blocks.push({ type: "actions", block_id: `act_${r.id}`, elements: [approve, { type: "button", action_id: REJECT, value: r.id, text: plain("Reject", 75) }] });
  return blocks;
}

// The card after a decision: same details, buttons replaced by who decided and when.
export function decidedBlocks(r: CardRecord, approveUrl: string, decision: "approved" | "rejected" | "expired", userId?: string, atMs = Date.now()): any[] {
  const who = userId && /^[UW][A-Z0-9]+$/.test(userId) ? ` by <@${userId}>` : "";
  const line = decision === "approved"
    ? `✅ Approved${who} at <!date^${Math.floor(atMs / 1000)}^{time}|now>. The assistant carries on (or repeats the call) once.`
    : decision === "rejected"
      ? `❌ Rejected${who} at <!date^${Math.floor(atMs / 1000)}^{time}|now>. Nothing ran.`
      : "⌛ This approval was already used, decided or expired. Nothing changed.";
  return [...detailBlocks(r, approveUrl).slice(0, -1), { type: "section", text: { type: "mrkdwn", text: line } }];
}

export const fallbackText = (r: CardRecord, mention: string[] = []) =>
  `${mention.filter((id) => /^[UW][A-Z0-9]{2,}$/.test(id)).map((id) => `<@${id}> `).join("")}${cut(`Omnigate approval needed: ${r.headline ?? r.title ?? r.tool}`, 300)}`;

// Posts the card. Never throws: a Slack outage must not break the approval (the web link still works).
export async function postApprovalCard(env: SlackEnv, r: CardRecord, approveUrl: string, fetcher: typeof fetch = fetch): Promise<{ ok: boolean; ts?: string; error?: string }> {
  if (!slackConfigured(env)) return { ok: false, error: "not_configured" };
  try {
    const res = await fetcher("https://slack.com/api/chat.postMessage", {
      method: "POST",
      headers: { "content-type": "application/json; charset=utf-8", authorization: `Bearer ${env.SLACK_BOT_TOKEN}` },
      body: JSON.stringify({ channel: env.SLACK_APPROVAL_CHANNEL, text: fallbackText(r, approverIds(env)), blocks: approvalBlocks(r, approveUrl, approverIds(env)), unfurl_links: false, unfurl_media: false }),
      signal: AbortSignal.timeout(5000),
    });
    const j = (await res.json().catch(() => ({}))) as { ok?: boolean; ts?: string; error?: string };
    return j.ok ? { ok: true, ts: j.ts } : { ok: false, error: String(j.error ?? `http_${res.status}`).slice(0, 100) };
  } catch (e) {
    return { ok: false, error: String((e as Error)?.name ?? "fetch_failed").slice(0, 100) };
  }
}

// Replaces the card in place after a decision (chat.update with the bot token; needs only chat:write).
export async function updateCard(env: SlackEnv, channel: string, ts: string, text: string, blocks: any[], fetcher: typeof fetch = fetch): Promise<void> {
  try {
    await fetcher("https://slack.com/api/chat.update", {
      method: "POST",
      headers: { "content-type": "application/json; charset=utf-8", authorization: `Bearer ${env.SLACK_BOT_TOKEN}` },
      body: JSON.stringify({ channel, ts, text, blocks }),
      signal: AbortSignal.timeout(5000),
    });
  } catch { /* the decision is already recorded; a stale card is only cosmetic */ }
}

// Finds the ack checkbox state in a block_actions payload (state.values[block_id][action_id]).
export function ackTicked(payload: any): boolean {
  const values = payload?.state?.values ?? {};
  for (const block of Object.values(values) as any[]) {
    const el = block?.[ACK];
    if (el && Array.isArray(el.selected_options) && el.selected_options.some((o: any) => o?.value === "on")) return true;
  }
  return false;
}
