// Slack approvals: every approval request is also posted to one Slack channel as a card with Approve / Reject
// buttons. Pressing a button calls /slack/interactions (slack-interactions.ts), which checks Slack's signature and
// that the presser is an allowed approver, then records the decision. A tool call that is waiting on the approval
// (see awaitDecision in approvals.ts) then carries on by itself.
//
// Pure helpers only (no Cloudflare imports), so they run under Node in the tests.

export interface SlackEnv {
  // Each of these four can be a Worker variable/secret or a secret in Infisical's /slack folder (slack-secrets.ts).
  SLACK_BOT_TOKEN?: string;        // xoxb-..., scope chat:write
  SLACK_SIGNING_SECRET?: string;   // the Slack app's signing secret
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

// Settings read from Infisical (slack-secrets.ts), kept per isolate. A Worker variable or secret of the same name wins.
type SlackSettings = { [K in keyof SlackEnv]?: string };
let fromInfisical: SlackSettings = {};
export const setSlackSettingsFromInfisical = (v: SlackSettings) => { fromInfisical = { ...v }; };
const setting = (env: SlackEnv, k: keyof SlackEnv) => env[k] || fromInfisical[k] || undefined;
export const botToken = (env: SlackEnv) => setting(env, "SLACK_BOT_TOKEN");
export const signingSecret = (env: SlackEnv) => setting(env, "SLACK_SIGNING_SECRET");
export const approvalChannel = (env: SlackEnv) => setting(env, "SLACK_APPROVAL_CHANNEL");

export const slackConfigured = (env: SlackEnv) =>
  !!(botToken(env) && signingSecret(env) && approvalChannel(env) && approverIds(env).length);

export const approverIds = (env: SlackEnv) =>
  (setting(env, "SLACK_APPROVER_IDS") ?? "").split(",").map((s) => s.trim()).filter((s) => /^[UW][A-Z0-9]{2,}$/.test(s));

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

const EYEBROW = { danger: "Destructive", token: "Token request", write: "Write" } as const;
const ICON = { danger: "🔴", token: "🔑", write: "🟡" } as const;

// Escapes text for mrkdwn so that user-controlled text cannot mention people, ping channels or make links
// (Slack only parses those inside < >, which become &lt; &gt; here).
const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const validIds = (ids: string[]) => ids.filter((id) => /^[UW][A-Z0-9]{2,}$/.test(id));

// The title without a trailing "(destructive)"-style note: the icon and the footer already say how risky it is.
const shortTitle = (r: CardRecord) => (r.title ?? "Approve this action?").replace(/\s*\([^()]*\)\s*$/, "") || "Approve this action?";

// What the card shows about the action: never a request body or secret value, only the same rows the web page shows,
// each cut short. User-controlled text is plain_text, escaped mrkdwn or rich_text, so it cannot mention people or make links.
// Layout: title, the action itself in a code box, a two-column grid of the remaining details, then a small footer.
function detailBlocks(r: CardRecord, approveUrl: string): any[] {
  const risk = r.risk ?? "danger";
  const blocks: any[] = [{ type: "header", text: plain(`${ICON[risk]} ${shortTitle(r)}`, 150) }];
  const headline = r.headline && r.headline !== r.title ? cut(r.headline, 1000) : "";
  if (headline) {
    blocks.push({ type: "rich_text", elements: [
      { type: "rich_text_section", elements: [{ type: "text", text: "What it will do", style: { bold: true } }] },
      { type: "rich_text_preformatted", elements: [{ type: "text", text: headline }] },
    ] });
  }
  // Rows that only repeat the action shown above (e.g. "Request: DELETE host", "Path: /x") are left out; warnings never are.
  const rows = rowsOf(r).filter((x) => x[2] === "warn" || !headline || !x[1] || !headline.includes(x[1]));
  for (let i = 0; i < rows.length && i < 20; i += 10) {
    blocks.push({
      type: "section",
      fields: rows.slice(i, i + 10).map((x) => ({
        type: "mrkdwn",
        text: cut(`${x[0] ? `*${esc(x[0])}*\n` : ""}${x[2] === "warn" ? "⚠️ " : ""}${esc(x[1])}`, 500),
      })),
    });
  }
  const more = [rows.length > 20 ? `${rows.length - 20} more lines` : "", r.table ? r.table.caption : "", r.bodyBytes ? `request body ${(r.bodyBytes / 1024).toFixed(1)} KB` : ""].filter(Boolean);
  blocks.push({
    type: "context",
    elements: [{ type: "mrkdwn", text: `⏳ Expires <!date^${Math.floor((r.created + 15 * 60_000) / 1000)}^{time}|in 15 minutes> · approves this exact request once · <${approveUrl}|See full details>${more.length ? ` · ${esc(cut(more.join(" · "), 300))}` : ""} · ${EYEBROW[risk]} · ${esc(cut(r.tool, 60))}` }],
  });
  return blocks;
}

const INTRO_RISK = { danger: " It can't be undone.", token: " The token works until it expires.", write: "" } as const;
const introText = (risk: keyof typeof ICON, ids: string[], label: string, ack: boolean) =>
  `${ids.map((id) => `<@${id}> `).join("")}Claude is waiting for your OK before it does this.${INTRO_RISK[risk]} ` +
  (ack ? `Nothing happens unless you tick the box and press *${esc(cut(label, 40))}*.` : `Press *${esc(cut(label, 40))}* or reply *ok* here (*no* rejects). Nothing happens until you do.`);

// `mention`: approver user ids to @-mention, so Slack pings them even when the channel is muted for bot messages.
export function approvalBlocks(r: CardRecord, approveUrl: string, mention: string[] = []): any[] {
  const risk = r.risk ?? "danger";
  const blocks = detailBlocks(r, approveUrl);
  const ids = validIds(mention);
  const label = r.button ?? (r.ack ? "Give token" : "Approve");
  blocks.splice(1, 0, { type: "section", text: { type: "mrkdwn", text: introText(risk, ids, label, !!r.ack) } });
  if (r.ack) {
    // Enforced by the server: Approve is refused unless this box is ticked in the message's state.
    blocks.push(
      { type: "section", text: plain(r.ack, 1000) },
      { type: "actions", block_id: `ack_${r.id}`, elements: [{ type: "checkboxes", action_id: ACK, options: [{ text: plain("Tick to confirm the line above", 75), value: "on" }] }] },
    );
  }
  const approve: any = {
    type: "button", action_id: APPROVE, value: r.id, style: risk === "danger" ? "danger" : "primary",
    text: { type: "plain_text", text: cut(`✅ ${label}`, 75), emoji: true },
  };
  if (risk !== "write") {
    approve.confirm = {
      title: plain("Are you sure?", 100),
      text: plain(risk === "token" ? "Whoever holds the token can use it until it expires." : "This change can't be undone.", 300),
      confirm: plain(cut(label, 30), 30), deny: plain("Cancel", 30), style: risk === "danger" ? "danger" : "primary",
    };
  }
  blocks.push({ type: "divider" });
  blocks.push({ type: "actions", block_id: `act_${r.id}`, elements: [approve, { type: "button", action_id: REJECT, value: r.id, text: { type: "plain_text", text: "❌ Reject", emoji: true } }] });
  return blocks;
}

// The card after a decision: same details, buttons replaced by who decided and when.
export function decidedBlocks(r: CardRecord, approveUrl: string, decision: "approved" | "rejected" | "expired", userId?: string, atMs = Date.now()): any[] {
  const who = userId && /^[UW][A-Z0-9]+$/.test(userId) ? ` by <@${userId}>` : "";
  const line = decision === "approved"
    ? `✅ *Approved*${who} at <!date^${Math.floor(atMs / 1000)}^{time}|now>. Claude can now run it, once.`
    : decision === "rejected"
      ? `❌ *Rejected*${who} at <!date^${Math.floor(atMs / 1000)}^{time}|now>. Nothing ran, and Claude was told not to retry.`
      : "⌛ This request was already decided or has expired. Nothing changed.";
  return [...detailBlocks(r, approveUrl).slice(0, -1), { type: "divider" }, { type: "section", text: { type: "mrkdwn", text: line } }];
}

// The notification text (what a phone shows): a plain question first, then the action.
export const fallbackText = (r: CardRecord, mention: string[] = []) =>
  `${validIds(mention).map((id) => `<@${id}> `).join("")}${cut(`Approve? ${shortTitle(r)}${r.headline ? `: ${r.headline}` : ""}`, 300)}`;

// Posts the card (with `mention`, @-mentions the approvers; off when they already got a DM). Never throws: a Slack outage must not break the approval (the web link still works).
export async function postApprovalCard(env: SlackEnv, r: CardRecord, approveUrl: string, fetcher: typeof fetch = fetch, mention = true): Promise<{ ok: boolean; ts?: string; error?: string }> {
  if (!slackConfigured(env)) return { ok: false, error: "not_configured" };
  try {
    const res = await fetcher("https://slack.com/api/chat.postMessage", {
      method: "POST",
      headers: { "content-type": "application/json; charset=utf-8", authorization: `Bearer ${botToken(env)}` },
      body: JSON.stringify({ channel: approvalChannel(env), text: fallbackText(r, mention ? approverIds(env) : []), blocks: approvalBlocks(r, approveUrl, mention ? approverIds(env) : []), unfurl_links: false, unfurl_media: false }),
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
      headers: { "content-type": "application/json; charset=utf-8", authorization: `Bearer ${botToken(env)}` },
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
