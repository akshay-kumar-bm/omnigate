// Approve by writing "ok" / "no" in the approval channel (slack-events.ts). This file holds the pure part (what a
// reply means) and the one Slack call it needs (a short bot message, usually in the card's thread).
import { botToken, type SlackEnv } from "./slack";

// What a reply means. Only short, unambiguous answers count; anything else gets a hint and changes nothing.
const YES = new Set(["ok", "okay", "k", "yes", "y", "yep", "yeah", "approve", "approved", "go", "do it", "ha", "haan", ":+1:", ":thumbsup:", "👍", "✅", ":white_check_mark:"]);
const NO = new Set(["no", "n", "nope", "reject", "rejected", "stop", "cancel", "deny", "dont", "don't", ":-1:", ":thumbsdown:", "👎", "❌", ":x:"]);
export function parseReply(text: string | undefined): "approved" | "rejected" | null {
  const t = (text ?? "").trim().toLowerCase().replace(/[.!]+$/, "").replace(/\s+/g, " ");
  if (YES.has(t)) return "approved";
  if (NO.has(t)) return "rejected";
  return null;
}

// A short bot message in the channel (or in a card's thread). Never throws.
export async function postReply(env: SlackEnv, channel: string, text: string, threadTs?: string, fetcher: typeof fetch = fetch): Promise<void> {
  try {
    await fetcher("https://slack.com/api/chat.postMessage", {
      method: "POST",
      headers: { "content-type": "application/json; charset=utf-8", authorization: `Bearer ${botToken(env)}` },
      body: JSON.stringify({ channel, text, ...(threadTs ? { thread_ts: threadTs } : {}), unfurl_links: false }),
      signal: AbortSignal.timeout(5000),
    });
  } catch { /* cosmetic */ }
}
