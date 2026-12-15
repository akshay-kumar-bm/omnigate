// Approve by replying in a Slack DM: each approval request is also sent to every approver as a direct message from the
// Omnigate bot. The phone shows it as a normal DM notification, and the approver can answer from the notification's
// Reply box ("ok" / "no") without opening Slack. The reply arrives as a `message.im` event at /slack/events
// (slack-events.ts), which checks Slack's signature, that the sender is an approver and that the DM is the one the
// request was sent to, then records the decision like a button press.
//
// Needs the Slack app scopes im:write (open the DM) and im:history (receive the replies), the Messages tab turned on
// in App Home, and an event subscription to message.im. Without them the DM is simply not sent; the channel card works
// as before. Pure helpers plus Slack API calls, so it runs under Node in the tests.
import { botToken, type CardRecord, type SlackEnv } from "./slack";

const cut = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
// Plain text for Slack: user-controlled text cannot mention people, ping channels or make links.
const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const shortTitle = (r: CardRecord) => (r.title ?? "Approve this action?").replace(/\s*\([^()]*\)\s*$/, "") || "Approve this action?";
const RISK = { danger: " It can't be undone.", token: " The token works until it expires.", write: "" } as const;

// The DM. Its first line is what the phone notification shows, so it carries the question and the action.
export function dmText(r: CardRecord, approveUrl: string): string {
  const what = r.headline && r.headline !== r.title ? r.headline : "";
  const first = esc(cut(`Approve? ${shortTitle(r)}${what ? `: ${what}` : ""}`, 300));
  const how = r.ack
    ? `This one needs the confirmation box, so approve it on the card in the approval channel or <${approveUrl}|here>. Reply *no* to reject.`
    : `Reply *ok* to approve or *no* to reject.${RISK[r.risk ?? "danger"]} Works once, for 15 minutes. <${approveUrl}|Details>`;
  return `${first}\n${how}`;
}

// What a reply means. Only short, unambiguous answers count; anything else gets a hint and changes nothing.
const YES = new Set(["ok", "okay", "k", "yes", "y", "yep", "yeah", "approve", "approved", "go", "do it", "ha", "haan", ":+1:", ":thumbsup:", "👍", "✅", ":white_check_mark:"]);
const NO = new Set(["no", "n", "nope", "reject", "rejected", "stop", "cancel", "deny", "dont", "don't", ":-1:", ":thumbsdown:", "👎", "❌", ":x:"]);
export function parseReply(text: string | undefined): "approved" | "rejected" | null {
  const t = (text ?? "").trim().toLowerCase().replace(/[.!]+$/, "").replace(/\s+/g, " ");
  if (YES.has(t)) return "approved";
  if (NO.has(t)) return "rejected";
  return null;
}

async function slackApi(env: SlackEnv, method: string, body: unknown, fetcher: typeof fetch): Promise<any> {
  const res = await fetcher(`https://slack.com/api/${method}`, {
    method: "POST",
    headers: { "content-type": "application/json; charset=utf-8", authorization: `Bearer ${botToken(env)}` },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(5000),
  });
  return res.json().catch(() => ({ ok: false, error: `http_${res.status}` }));
}

// Opens the DM with each approver and sends the request. Never throws; returns the DMs that were sent.
export async function sendApprovalDms(env: SlackEnv, r: CardRecord, approveUrl: string, users: string[], fetcher: typeof fetch = fetch): Promise<{ sent: { user: string; channel: string; ts: string }[]; error?: string }> {
  const sent: { user: string; channel: string; ts: string }[] = [];
  let error: string | undefined;
  for (const user of users.slice(0, 5)) {
    try {
      const open = await slackApi(env, "conversations.open", { users: user }, fetcher);
      const channel = open?.channel?.id;
      if (!open?.ok || typeof channel !== "string") { error = String(open?.error ?? "open_failed").slice(0, 100); continue; }
      const post = await slackApi(env, "chat.postMessage", { channel, text: dmText(r, approveUrl), unfurl_links: false, unfurl_media: false }, fetcher);
      if (post?.ok && typeof post.ts === "string") sent.push({ user, channel, ts: post.ts });
      else error = String(post?.error ?? "post_failed").slice(0, 100);
    } catch (e) {
      error = String((e as Error)?.name ?? "fetch_failed").slice(0, 100);
    }
  }
  return { sent, ...(error ? { error } : {}) };
}

// A short bot message in the DM (the answer to a reply). Never throws.
export async function postDm(env: SlackEnv, channel: string, text: string, threadTs?: string, fetcher: typeof fetch = fetch): Promise<void> {
  try { await slackApi(env, "chat.postMessage", { channel, text, ...(threadTs ? { thread_ts: threadTs } : {}), unfurl_links: false }, fetcher); } catch { /* cosmetic */ }
}

// Rewrites the request DM after a decision, so it no longer asks for a reply. Never throws.
export async function updateDm(env: SlackEnv, channel: string, ts: string, r: CardRecord, line: string, fetcher: typeof fetch = fetch): Promise<void> {
  const first = esc(cut(`${shortTitle(r)}${r.headline && r.headline !== r.title ? `: ${r.headline}` : ""}`, 300));
  try { await slackApi(env, "chat.update", { channel, ts, text: `${first}\n${line}` }, fetcher); } catch { /* cosmetic */ }
}
