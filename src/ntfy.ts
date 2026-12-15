// Phone approvals with ntfy (https://ntfy.sh): every approval request is also pushed to an ntfy topic as a phone
// notification with Approve and Reject buttons in the notification itself. A tap makes the ntfy app POST to a one-time
// URL on this Worker (/ntfy/<id>/<approve|reject>/<key>), which records the decision; a tool call that is waiting on
// the approval (awaitDecision in approvals.ts) then carries on by itself.
//
// Who can approve: whoever can read the topic, since the button URLs travel in the notification. So the topic name is
// treated as a secret (long and random), and NTFY_TOKEN can protect it on a server with access control. Each button key
// is random per request, stored only as a hash, works for that one request and only while it is pending.
// Requests with a must-tick box (tokens, gateway, set_secret) get no Approve button here: they are approved in Slack or on
// the web page, where the box is enforced. Reject is always one tap.
//
// Pure helpers plus one fetch, so it runs under Node in the tests.

export interface NtfyEnv {
  NTFY_TOPIC?: string;  // topic name (treat as a password); approvals are pushed only when this is set
  NTFY_SERVER?: string; // default https://ntfy.sh
  NTFY_TOKEN?: string;  // optional access token (Bearer) for a protected topic
}

export const NTFY_PREFIX = "/ntfy/";
const TOPIC_RE = /^[A-Za-z0-9_-]{1,64}$/;

export const ntfyTopic = (env: NtfyEnv) => (env.NTFY_TOPIC && TOPIC_RE.test(env.NTFY_TOPIC.trim()) ? env.NTFY_TOPIC.trim() : undefined);
export const ntfyConfigured = (env: NtfyEnv) => !!ntfyTopic(env);
export const ntfyServer = (env: NtfyEnv) => {
  const s = (env.NTFY_SERVER ?? "").trim().replace(/\/+$/, "");
  return /^https:\/\/[A-Za-z0-9.-]+(:\d+)?$/.test(s) ? s : "https://ntfy.sh";
};

const b64u = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
export const newButtonKey = () => b64u(crypto.getRandomValues(new Uint8Array(24)));
export async function keyHash(key: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`ntfy-button\n${key}`));
  return [...new Uint8Array(d)].map((x) => x.toString(16).padStart(2, "0")).join("");
}
export function sameString(a: string, b: string) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

// The parts of an approval record the notification needs.
export interface PushRecord {
  id: string;
  title?: string;
  risk?: "danger" | "token" | "write";
  headline?: string;
  summary: string[];
  ack?: string;
  button?: string;
}

const cut = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const shortTitle = (r: PushRecord) => (r.title ?? "Approve this action?").replace(/\s*\([^()]*\)\s*$/, "") || "Approve this action?";
const TAG = { danger: "red_circle", token: "key", write: "yellow_circle" } as const;
const RISK_LINE = { danger: "It can't be undone.", token: "The token works until it expires.", write: "" } as const;

// The ntfy JSON message (https://docs.ntfy.sh/publish/#publish-as-json). Only the summary lines, never a body or a secret.
export function ntfyMessage(env: NtfyEnv, r: PushRecord, approveUrl: string, buttonUrl: (d: "approve" | "reject") => string) {
  const risk = r.risk ?? "danger";
  const what = r.headline ?? r.summary[0] ?? shortTitle(r);
  const details = r.summary.filter((l) => l !== what && l !== r.title).slice(0, 4);
  const how = r.ack
    ? "This one needs the confirmation box: open it to approve, or tap Reject."
    : "Tap Approve to let Claude do it once, or Reject to stop it.";
  const message = cut([what, ...details, [RISK_LINE[risk], how].filter(Boolean).join(" ")].join("\n"), 1500);
  const actions: any[] = [];
  if (!r.ack) actions.push({ action: "http", label: cut(r.button ?? "Approve", 40), url: buttonUrl("approve"), method: "POST", clear: true });
  actions.push({ action: "http", label: "Reject", url: buttonUrl("reject"), method: "POST", clear: true });
  actions.push({ action: "view", label: r.ack ? "Open to approve" : "Details", url: approveUrl, clear: false });
  return {
    topic: ntfyTopic(env),
    title: cut(`Approve? ${shortTitle(r)}`, 200),
    message,
    priority: risk === "write" ? 4 : 5,
    tags: [TAG[risk]],
    click: approveUrl,
    actions,
  };
}

export async function pushApproval(env: NtfyEnv, r: PushRecord, approveUrl: string, buttonUrl: (d: "approve" | "reject") => string, fetcher: typeof fetch = fetch): Promise<{ ok: boolean; error?: string }> {
  if (!ntfyConfigured(env)) return { ok: false, error: "not_configured" };
  try {
    const headers: Record<string, string> = { "content-type": "application/json" };
    if (env.NTFY_TOKEN) headers.authorization = `Bearer ${env.NTFY_TOKEN.trim()}`;
    const res = await fetcher(`${ntfyServer(env)}/`, {
      method: "POST", headers, body: JSON.stringify(ntfyMessage(env, r, approveUrl, buttonUrl)), signal: AbortSignal.timeout(8000),
    });
    return res.ok ? { ok: true } : { ok: false, error: `ntfy ${res.status}` };
  } catch (e) {
    return { ok: false, error: (e as Error).name };
  }
}

// /ntfy/<id>/<approve|reject>/<key>
export function parseButtonPath(pathname: string): { id: string; decision: "approved" | "rejected"; key: string } | null {
  const m = /^\/ntfy\/([A-Za-z0-9_-]{16,64})\/(approve|reject)\/([A-Za-z0-9_-]{20,64})$/.exec(pathname);
  return m ? { id: m[1], decision: m[2] === "approve" ? "approved" : "rejected", key: m[3] } : null;
}
