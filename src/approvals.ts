// Human approval for risky actions, enforced by the server (not by the model).
//
// Flow: a tool that needs approval is called without `approval_id` -> requestApproval() stores a pending record
// bound to a fingerprint of the exact tool + arguments and returns a link. The human opens the link, signs in with
// Google (an account in ALLOWED_EMAILS) and presses Approve. The model then repeats the identical call with the
// approval_id; checkApproval() verifies the fingerprint, consumes the record (single use) and lets it run.
// A model cannot approve its own request: that needs a Google sign-in (done once; it leaves a 12-hour HttpOnly session
// cookie in the human's browser) plus a one-time confirm nonce, and the confirming request must carry that cookie.
// Some requests (handing out a token) also carry an `ack`: a checkbox the human must tick, enforced here on the server.
//
// Slack (optional, slack.ts): when configured, every request is also posted to a Slack channel as a card with
// Approve / Reject. A press there records the decision (slack-interactions.ts), and a tool call that is waiting on it
// (awaitDecision) goes on by itself, so the assistant does not have to repeat the call. The web link stays as a
// fallback unless APPROVAL_WEB is "off". An approver can also answer by writing "ok" / "no" in the approval channel
// (a plain message answers the newest waiting card, a reply in a card's thread that card; slack-events.ts). With
// SLACK_APPROVAL_DM=on each approver also gets the request as a DM from the bot and can answer it there (slack-dm.ts).
import type { Env } from "./server";
import { approvalChannel, approverIds, decidedBlocks, postApprovalCard, slackConfigured, updateCard, type SlackEnv } from "./slack";
import { loadSlackSettings, type SlackLoadEnv } from "./slack-secrets";
import { postDm, sendApprovalDms, updateDm } from "./slack-dm";

type ApprovalEnv = Pick<Env, "OAUTH_KV" | "APPROVAL_STORE" | "PUBLIC_URL" | "GOOGLE_CLIENT_ID" | "GOOGLE_CLIENT_SECRET" | "ALLOWED_EMAILS"> & SlackEnv & SlackLoadEnv & {
  APPROVAL_WEB?: string;          // "off": the web page shows the action but cannot approve it (Slack only)
  APPROVAL_WAIT_SECONDS?: string; // how long a tool call waits for a Slack decision (default 45, 0 = don't wait, max 120)
  SLACK_APPROVAL_DM?: string;     // "on": also DM each approver (answer there with ok / no); off by default
};

// What the human is shown. `risk` picks the colour and wording; `ack` (if set) is a checkbox that must be ticked to approve.
export interface ApprovalSpec {
  title: string;
  risk?: "danger" | "token" | "write";
  rows: ([label: string, value: string] | [label: string, value: string, flag: "warn"])[];
  ack?: string;
  button?: string;                                               // label of the approve button (default: Give token with ack, else Approve)
  headline?: string;                                             // one plain-language line: action, target, size
  table?: { caption: string; columns: string[]; rows: string[][] }; // preview of the first records of a list body
  body?: string;                                                 // full request body (compact, up to 200 KB), collapsed
  bodyBytes?: number;
}

// What the model is told an approval is for: the summary line and the facts, never a dump of the body.
export const actionLines = (spec: ApprovalSpec) => [spec.headline ?? spec.title, ...(spec.headline ? [spec.title] : []), ...spec.rows.map(([k, v]) => `${k}: ${v}`)];

export interface ApprovalRecord {
  id: string;
  tool: string;
  title?: string;
  risk?: "danger" | "token" | "write";
  rows?: ([string, string] | [string, string, "warn"])[];
  ack?: string;
  button?: string;
  headline?: string;
  table?: { caption: string; columns: string[]; rows: string[][] };
  body?: string;
  bodyBytes?: number;
  summary: string[]; // plain-text version of the rows; also what older records contain
  fp: string;
  status: "pending" | "approved" | "rejected";
  approver?: string;
  created: number;
  slack?: { channel: string; ts: string }; // the card, so it can be updated after a decision
  dms?: { user: string; channel: string; ts: string }[]; // the DMs sent to approvers (answered by replying ok / no)
}

// Approvals, sessions, nonces and sign-in state live in a Durable Object (strongly consistent). Workers KV is only
// eventually consistent, so an approval made in one region could still read as "pending" elsewhere for up to a minute.
// KV is the fallback only when the binding is absent (local tests).
export interface Store {
  get(k: string): Promise<string | null>;
  put(k: string, v: string, ttlSeconds: number): Promise<void>;
  delete(k: string): Promise<void>;
  // Writes only if the value is still `expected`; false if it changed meanwhile.
  swap(k: string, expected: string, v: string, ttlSeconds: number): Promise<boolean>;
  // Resolves when the value differs from prev, or after ms (returns the current value).
  waitChange(k: string, prev: string | null, ms: number): Promise<string | null>;
}
// Also used for the session vault, run_code journals and gateway sessions (all short-lived, all strongly consistent).
export const store = (env: Pick<ApprovalEnv, "OAUTH_KV" | "APPROVAL_STORE">): Store => {
  if (env.APPROVAL_STORE) {
    const s = env.APPROVAL_STORE.get(env.APPROVAL_STORE.idFromName("global"));
    return { get: (k) => s.get(k), put: (k, v, t) => s.put(k, v, t), delete: (k) => s.delete(k),
      swap: (k, e, v, t) => s.swap(k, e, v, t), waitChange: (k, p, ms) => s.waitChange(k, p, ms) };
  }
  const kv = env.OAUTH_KV;
  const get = (k: string) => kv.get(k);
  return {
    get, put: (k, v, t) => kv.put(k, v, { expirationTtl: Math.max(60, t) }), delete: (k) => kv.delete(k),
    // Not atomic on KV; KV is only used in local tests.
    swap: async (k, e, v, t) => { if ((await get(k)) !== e) return false; await kv.put(k, v, { expirationTtl: Math.max(60, t) }); return true; },
    // Local tests only: poll.
    waitChange: async (k, prev, ms) => {
      const end = Date.now() + ms;
      for (;;) {
        const cur = await get(k);
        if (cur !== prev || Date.now() >= end) return cur;
        await new Promise((r) => setTimeout(r, Math.min(250, Math.max(0, end - Date.now()))));
      }
    },
  };
};

const TTL_SECONDS = 15 * 60;
const SESSION_SECONDS = 12 * 60 * 60;
const COOKIE = "__Host-ap_session";
const ID_RE = /^[A-Za-z0-9_-]{16,64}$/;

const b64u = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const rand = (n = 18) => b64u(crypto.getRandomValues(new Uint8Array(n)));
const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

async function sha256Hex(s: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((x) => x.toString(16).padStart(2, "0")).join("");
}

function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (v && typeof v === "object") {
    return `{${Object.keys(v as object).sort().filter((k) => (v as any)[k] !== undefined).map((k) => `${JSON.stringify(k)}:${canonical((v as any)[k])}`).join(",")}}`;
  }
  return JSON.stringify(v);
}

// Identifies the exact action; `approval_id` is excluded so the retry matches the original call.
export const fingerprint = (tool: string, args: Record<string, unknown>) => {
  const { approval_id: _ignored, ...rest } = args;
  return sha256Hex(`${tool}\n${canonical(rest)}`);
};

const loadRaw = async (env: ApprovalEnv, id: string): Promise<string | null> => (ID_RE.test(id) ? store(env).get(`approval:${id}`) : null);
const load = async (env: ApprovalEnv, id: string): Promise<ApprovalRecord | null> => {
  const raw = await loadRaw(env, id);
  return raw ? (JSON.parse(raw) as ApprovalRecord) : null;
};
// For the Slack handler: what a pending approval asks for (e.g. whether it has a must-tick box).
export const peekApproval = (env: ApprovalEnv, id: string) => load(env, id);
// Time left until the record's original expiry (at least a minute, so a late decision can still be used).
const ttlLeft = (r: ApprovalRecord) => Math.max(60, Math.ceil((r.created + TTL_SECONDS * 1000 - Date.now()) / 1000));
const save = (env: ApprovalEnv, r: ApprovalRecord) => store(env).put(`approval:${r.id}`, JSON.stringify(r), TTL_SECONDS);
export const approvalUrl = (env: ApprovalEnv, id: string) => `${env.PUBLIC_URL}/approve/${id}`;

export async function requestApproval(env: ApprovalEnv, tool: string, args: Record<string, unknown>, spec: ApprovalSpec) {
  const id = rand();
  const r: ApprovalRecord = {
    id, tool, title: spec.title, risk: spec.risk, rows: spec.rows, ack: spec.ack, button: spec.button,
    headline: spec.headline, table: spec.table, body: spec.body, bodyBytes: spec.bodyBytes,
    summary: actionLines(spec),
    fp: await fingerprint(tool, args), status: "pending", created: Date.now(),
  };
  await save(env, r);
  const url = approvalUrl(env, id);
  let slack: "sent" | "failed" | undefined;
  await loadSlackSettings(env);
  if (slackConfigured(env)) {
    // Saved first, so a press or reply that arrives before this returns finds the record.
    // A DM to each approver first (that is the ping); the channel card then @-mentions only if no DM went out.
    const dm = env.SLACK_APPROVAL_DM === "on" ? await sendApprovalDms(env, r, url, approverIds(env)) : { sent: [] as { user: string; channel: string; ts: string }[], error: undefined as string | undefined };
    if (dm.error) console.error("slack approval DM not sent", dm.error);
    for (const d of dm.sent) {
      // Older requests still waiting in the same DM stop taking a plain reply, so "ok" always means the newest one.
      for (const o of await pendingInDm(env, d.channel, d.user)) {
        const od = o.dms?.find((x) => x.channel === d.channel && x.user === d.user);
        if (od && o.id !== id) await updateDm(env, od.channel, od.ts, o, "A newer request came in. To answer this one, reply in this thread or use the card.");
      }
      await rememberDm(env, d.channel, id);
    }
    const posted = await postApprovalCard(env, r, url, fetch, dm.sent.length === 0);
    slack = posted.ok || dm.sent.length ? "sent" : "failed";
    if ((posted.ok && posted.ts) || dm.sent.length) {
      // Only if nothing changed meanwhile (a fast press must not be overwritten); retried if one got in first.
      for (let i = 0; i < 3; i++) {
        const raw = await loadRaw(env, id);
        if (!raw) break;
        const cur = JSON.parse(raw) as ApprovalRecord;
        const next: ApprovalRecord = { ...cur, ...(posted.ok && posted.ts ? { slack: { channel: approvalChannel(env)!, ts: posted.ts } } : {}), ...(dm.sent.length ? { dms: dm.sent } : {}) };
        if (await store(env).swap(`approval:${id}`, raw, JSON.stringify(next), ttlLeft(cur))) {
          // Decided before the card and DMs were saved on the record: bring them up to date now.
          if (cur.status !== "pending") await syncCard(env, next, cur.status, "");
          // A message in the channel ("ok" / "no") answers the newest waiting card there.
          if (next.slack) await rememberDm(env, next.slack.channel, id);
          break;
        }
      }
    }
    if (!posted.ok) {
      console.error("slack approval card not posted", posted.error);
      // A revoked or rotated bot token: read Infisical again next time (at most once a minute).
      if (/auth|token|account_inactive/.test(posted.error ?? "")) void loadSlackSettings(env, { refresh: true });
    }
  }
  return { id, url, expiresInMinutes: TTL_SECONDS / 60, slack };
}

// How long a tool call holds on for a Slack decision. Without Slack nobody is notified, so there is nothing to wait for.
// Loads the Slack settings from Infisical first if needed (cached per isolate).
export const slackWaitMs = async (env: ApprovalEnv) => { await loadSlackSettings(env); return approvalWaitMs(env); };
export const approvalWaitMs = (env: ApprovalEnv) => {
  if (!slackConfigured(env)) return 0;
  const n = Number(env.APPROVAL_WAIT_SECONDS ?? "45");
  return Number.isFinite(n) ? Math.min(120, Math.max(0, n)) * 1000 : 45_000;
};

// Waits (one long call into the store, no polling) until the approval is decided, gone, or ms pass.
export async function awaitDecision(env: ApprovalEnv, id: string, ms: number): Promise<"approved" | "rejected" | "pending" | "gone"> {
  if (!ID_RE.test(id)) return "gone";
  const key = `approval:${id}`;
  const st = store(env);
  const end = Date.now() + ms;
  let raw = await st.get(key);
  for (;;) {
    if (!raw) return "gone";
    const status = (JSON.parse(raw) as ApprovalRecord).status;
    if (status !== "pending") return status;
    const left = end - Date.now();
    if (left <= 0) return "pending";
    // Other writes to the record (e.g. adding the Slack ts) also wake us; loop until the status changes.
    raw = await st.waitChange(key, raw, left);
  }
}

// Records a decision on a pending approval. Returns the record as it was before, or why nothing changed.
export async function decide(env: ApprovalEnv, id: string, decision: "approved" | "rejected", approver: string): Promise<{ ok: true; record: ApprovalRecord } | { ok: false; reason: "gone" | "decided"; record?: ApprovalRecord }> {
  // Compare-and-swap, so two presses at once (Slack and the web page, or a double tap) cannot both count.
  for (let i = 0; i < 3; i++) {
    const raw = await loadRaw(env, id);
    if (!raw) return { ok: false, reason: "gone" };
    const r = JSON.parse(raw) as ApprovalRecord;
    if (r.status !== "pending") return { ok: false, reason: "decided", record: r };
    // As before Slack: an approval can be used within 15 minutes of the decision.
    if (await store(env).swap(`approval:${id}`, raw, JSON.stringify({ ...r, status: decision, approver }), TTL_SECONDS)) return { ok: true, record: r };
  }
  return { ok: false, reason: "decided" };
}

// The approvals sent to one conversation (a DM, or the approval channel's cards), newest last.
const dmKey = (channel: string) => `slackdm:${channel}`;
async function rememberDm(env: ApprovalEnv, channel: string, id: string) {
  const ids = JSON.parse((await store(env).get(dmKey(channel))) ?? "[]") as string[];
  await store(env).put(dmKey(channel), JSON.stringify([...ids.filter((x) => x !== id), id].slice(-20)), TTL_SECONDS);
}
// Pending approvals whose card is in this channel, newest first.
export async function pendingInChannel(env: ApprovalEnv, channel: string): Promise<ApprovalRecord[]> {
  const ids = JSON.parse((await store(env).get(dmKey(channel))) ?? "[]") as string[];
  const out: ApprovalRecord[] = [];
  for (const id of [...ids].reverse()) {
    const r = await load(env, id);
    if (r && r.status === "pending" && r.slack?.channel === channel) out.push(r);
  }
  return out;
}
// Pending approvals that were sent to this DM channel and this user, newest first.
export async function pendingInDm(env: ApprovalEnv, channel: string, user: string): Promise<ApprovalRecord[]> {
  const ids = JSON.parse((await store(env).get(dmKey(channel))) ?? "[]") as string[];
  const out: ApprovalRecord[] = [];
  for (const id of [...ids].reverse()) {
    const r = await load(env, id);
    // The record's own list decides: the DM must be one this request was sent to, for this user.
    if (r && r.status === "pending" && r.dms?.some((d) => d.channel === channel && d.user === user)) out.push(r);
  }
  return out;
}

const DM_LINE = { approved: "✅ Approved. Claude can now run it, once.", rejected: "❌ Rejected. Nothing ran." } as const;

// After a decision (web page, a button on the card, or a DM reply), show it on the Slack card and in the DMs.
// `skipCard`: the card was already updated by the button handler.
export async function syncCard(env: ApprovalEnv, r: ApprovalRecord, decision: "approved" | "rejected", where = "on the web page", skipCard = false, userId?: string) {
  if (!r.slack && !r.dms?.length) return;
  await loadSlackSettings(env);
  if (!slackConfigured(env)) return;
  const jobs: Promise<void>[] = [];
  if (r.slack && !skipCard) jobs.push(updateCard(env, r.slack.channel, r.slack.ts, `Omnigate approval ${decision} ${where}`.trim(), decidedBlocks(r, approvalUrl(env, r.id), decision, userId)));
  for (const d of r.dms ?? []) jobs.push(updateDm(env, d.channel, d.ts, r, DM_LINE[decision]));
  await Promise.all(jobs);
}
export { postDm };

// Single use: an approved record that matches is deleted as it is accepted.
export async function checkApproval(env: ApprovalEnv, id: string, tool: string, args: Record<string, unknown>): Promise<{ ok: true } | { ok: false; reason: string }> {
  const r = await load(env, id);
  if (!r) return { ok: false, reason: "That approval does not exist or has expired." };
  if (r.tool !== tool || r.fp !== (await fingerprint(tool, args))) return { ok: false, reason: "That approval was given for a different action. Request a new one." };
  if (r.status === "rejected") {
    await store(env).delete(`approval:${id}`);
    return { ok: false, reason: `The user rejected this action${r.approver ? ` (${r.approver})` : ""}. Do not retry it; ask the user what to do instead.` };
  }
  if (r.status !== "approved") return { ok: false, reason: `Not approved yet. Ask the user to ${r.slack ? "press Approve on the card in Slack, or " : ""}open ${approvalUrl(env, id)} and press Approve.` };
  await store(env).delete(`approval:${id}`);
  return { ok: true };
}

// ---- Page design ------------------------------------------------------------------------------------------
// No scripts: CSP forbids them. The "tick the box" gate is enforced on the server; CSS (:has) only dims the button.

const PAGE_HEADERS = {
  "content-type": "text/html; charset=utf-8",
  "cache-control": "no-store",
  "x-frame-options": "DENY",
  "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https://accounts.google.com; frame-ancestors 'none'; base-uri 'none'",
};

const CSS = `
:root{--bg:#f4f5f7;--card:#fff;--ink:#14171a;--mute:#5b6670;--line:#e2e5e9;--soft:#f7f8fa;--on:#fff;--danger:#b3261e;--token:#8a5200;--ok:#17653f;--neutral:#4b5563;--write:#1d4ed8}
@media (prefers-color-scheme:dark){:root{--bg:#0e1113;--card:#171b1f;--ink:#eef1f4;--mute:#99a4ae;--line:#293038;--soft:#1d2227;--on:#101315;--danger:#ff8a80;--token:#f2b955;--ok:#59d49a;--neutral:#aab4be;--write:#8ab4f8}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;padding:16px}
.card{max-width:34rem;margin:24px auto;background:var(--card);border:1px solid var(--line);border-top:6px solid var(--tone);border-radius:16px;padding:24px;box-shadow:0 1px 2px rgba(0,0,0,.04)}
.tone-danger{--tone:var(--danger)}.tone-token{--tone:var(--token)}.tone-ok{--tone:var(--ok)}.tone-neutral{--tone:var(--neutral)}.tone-write{--tone:var(--write)}
.head{display:flex;gap:14px;align-items:center}
.badge{flex:none;width:44px;height:44px;border-radius:50%;display:grid;place-items:center;background:var(--tone);color:var(--on);font-size:22px;font-weight:700}
.eyebrow{margin:0;font-size:.78rem;letter-spacing:.06em;text-transform:uppercase;color:var(--tone);font-weight:700}
h1{margin:2px 0 0;font-size:1.35rem;line-height:1.25}
.lead{color:var(--mute);margin:16px 0 4px}
.rows{margin:16px 0;border:1px solid var(--line);border-radius:12px;overflow:hidden;background:var(--soft)}
.rows div{display:grid;grid-template-columns:7rem 1fr;gap:12px;padding:10px 14px;border-top:1px solid var(--line)}
.rows div:first-child{border-top:0}
dt{color:var(--mute);font-size:.85rem;padding-top:1px}
dd{margin:0;font:.9rem ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere;white-space:pre-wrap;max-height:22rem;overflow:auto}
.rows .warn{background:color-mix(in srgb,var(--danger) 10%,transparent)}
.rows .warn dd{color:var(--danger);font-weight:700}
.meta{font-size:.85rem;color:var(--mute);margin:8px 0 0}
.ack{display:flex;gap:12px;align-items:flex-start;padding:14px;border:2px solid var(--tone);border-radius:12px;margin:16px 0 0;cursor:pointer}
.ack input{flex:none;width:22px;height:22px;margin:2px 0 0;accent-color:var(--tone)}
.ack span{font-weight:600}
.err{background:color-mix(in srgb,var(--danger) 12%,transparent);border:1px solid var(--danger);color:var(--ink);border-radius:10px;padding:10px 14px;margin:16px 0 0}
.actions{display:flex;gap:12px;flex-wrap:wrap;margin-top:20px}
button{min-height:46px;padding:0 22px;font:inherit;font-weight:700;border-radius:10px;border:2px solid var(--ink);background:transparent;color:var(--ink);cursor:pointer}
button.primary{background:var(--tone);border-color:var(--tone);color:var(--on)}
button:focus-visible{outline:3px solid var(--tone);outline-offset:2px}
form.gated:has(.ack input:not(:checked)) button.primary{opacity:.35;cursor:not-allowed}
.foot{margin-top:22px;padding-top:14px;border-top:1px solid var(--line);font-size:.85rem;color:var(--mute);display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}
.foot form{margin:0}
.link{min-height:0;padding:0;border:0;font-weight:400;color:var(--mute);text-decoration:underline;font-size:.85rem}
p{margin:12px 0}
.headline{font-size:1.1rem;font-weight:700;margin:16px 0 4px;overflow-wrap:anywhere}
.tablewrap{margin:12px 0;border:1px solid var(--line);border-radius:12px;overflow:auto;max-height:24rem}
.tablewrap table{border-collapse:collapse;width:100%;font:.82rem ui-monospace,SFMono-Regular,Menlo,monospace}
.tablewrap caption{text-align:left;padding:8px 12px;color:var(--mute);font:.8rem system-ui,sans-serif;caption-side:top}
.tablewrap th,.tablewrap td{padding:6px 10px;border-top:1px solid var(--line);text-align:left;white-space:nowrap;max-width:16rem;overflow:hidden;text-overflow:ellipsis}
.tablewrap th{background:var(--soft);color:var(--mute);font-weight:600}
details.body{margin:12px 0;border:1px solid var(--line);border-radius:12px;background:var(--soft)}
details.body summary{cursor:pointer;padding:10px 14px;color:var(--mute);font-size:.9rem}
details.body pre{margin:0;padding:10px 14px;border-top:1px solid var(--line);max-height:28rem;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;font:.8rem ui-monospace,SFMono-Regular,Menlo,monospace}
`;

type Tone = "danger" | "token" | "write" | "ok" | "neutral";
const GLYPH: Record<Tone, string> = { danger: "!", token: "&#128273;", write: "&#9998;", ok: "&#10003;", neutral: "i" };
const EYEBROW: Record<Tone, string> = { danger: "Destructive action", token: "Token request", write: "Write request", ok: "Done", neutral: "Approvals" };

const shell = (title: string, tone: Tone, inner: string, status = 200, extra: Record<string, string> = {}, eyebrow?: string) =>
  new Response(
    `<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><meta name=color-scheme content="light dark"><title>${esc(title)}</title><style>${CSS}</style>
<main class="card tone-${tone}"><div class=head><div class=badge aria-hidden=true>${GLYPH[tone]}</div><div><p class=eyebrow>${esc(eyebrow ?? EYEBROW[tone])}</p><h1>${esc(title)}</h1></div></div>${inner}</main></html>`,
    { status, headers: { ...PAGE_HEADERS, ...extra } },
  );

const rowsOf = (r: ApprovalRecord): ([string, string] | [string, string, "warn"])[] =>
  r.rows ?? r.summary.map((l) => { const i = l.indexOf(": "); return (i > 0 ? [l.slice(0, i), l.slice(i + 2)] : ["", l]) as [string, string]; });
const titleOf = (r: ApprovalRecord) => r.title ?? "Approve this action?";
const toneOf = (r: ApprovalRecord): Tone => r.risk ?? "danger";
const kbLabel = (n?: number) => (!n ? "" : n < 1024 ? ` (${n} B)` : ` (${(n / 1024).toFixed(1)} KB)`);
// Summary line, preview table, rows, then the full body collapsed (no script: <details>).
const detailHtml = (r: ApprovalRecord) =>
  `${r.headline ? `<p class=headline>${esc(r.headline)}</p>` : ""}` +
  (r.table && r.table.rows.length
    ? `<div class=tablewrap><table><caption>${esc(r.table.caption)}</caption><thead><tr>${r.table.columns.map((c) => `<th>${esc(c)}</th>`).join("")}</tr></thead><tbody>${r.table.rows.map((row) => `<tr>${row.map((c) => `<td title="${esc(c)}">${esc(c)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`
    : "") +
  rowsHtml(r) +
  (r.body ? `<details class=body><summary>Full request body${kbLabel(r.bodyBytes)}</summary><pre>${esc(r.body)}</pre></details>` : "");
const rowsHtml = (r: ApprovalRecord) =>
  `<dl class=rows>${rowsOf(r).map((x) => `<div${x[2] === "warn" ? " class=warn" : ""}><dt>${esc(x[0])}</dt><dd>${esc(x[1])}</dd></div>`).join("")}</dl>`;
const hhmm = (ms: number) => new Date(ms).toISOString().slice(11, 16) + " UTC";

const message = (title: string, tone: Tone, body: string, status = 200, extra: Record<string, string> = {}) =>
  shell(title, tone, `<p class=lead>${body}</p>`, status, extra);

// ---- Browser session: Google sign-in once, then approvals are one click --------------------------------------
const sessionCookie = (token: string, maxAge: number) => `${COOKIE}=${token}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${maxAge}`;
const cookieValue = (req: Request) => (req.headers.get("cookie") ?? "").split(/;\s*/).map((c) => c.split("=")).find(([k]) => k === COOKIE)?.[1] ?? "";

export async function createSession(env: ApprovalEnv, email: string): Promise<string> {
  const token = rand(24);
  await store(env).put(`apsession:${token}`, JSON.stringify({ email, created: Date.now() }), SESSION_SECONDS);
  return sessionCookie(token, SESSION_SECONDS);
}
async function getSession(req: Request, env: ApprovalEnv): Promise<{ email: string } | null> {
  const token = cookieValue(req);
  if (!/^[A-Za-z0-9_-]{16,64}$/.test(token)) return null;
  const raw = await store(env).get(`apsession:${token}`);
  return raw ? (JSON.parse(raw) as { email: string }) : null;
}

// The review page: the exact action, an optional must-tick box, Approve / Deny. The nonce is bound to this approval
// and this signed-in email.
async function reviewPage(env: ApprovalEnv, r: ApprovalRecord, email: string, extra: Record<string, string> = {}, error?: string) {
  const nonce = rand(24);
  await store(env).put(`apconfirm:${nonce}`, JSON.stringify({ id: r.id, email }), 300);
  const tone = toneOf(r);
  const lead = tone === "token"
    ? "An AI assistant is asking for a temporary access token. Whoever holds it can use it until it expires."
    : tone === "write"
      ? "An AI assistant wants to change something with your credentials. Check every line, especially recipients. Nothing happens unless you approve."
      : "An AI assistant wants to make a change that can't be undone. Nothing happens unless you approve.";
  const ack = r.ack ? `<label class=ack><input type=checkbox name=ack value=on required><span>${esc(r.ack)}</span></label>` : "";
  return shell(
    titleOf(r),
    tone,
    `<p class=lead>${lead}</p>${detailHtml(r)}
<p class=meta>Requested ${hhmm(r.created)} &middot; this link expires ${hhmm(r.created + TTL_SECONDS * 1000)} &middot; works once</p>
${error ? `<div class=err role=alert>${esc(error)}</div>` : ""}
<form method=post action="/approve/${esc(r.id)}/confirm" class="${r.ack ? "gated" : ""}"><input type=hidden name=nonce value="${esc(nonce)}">${ack}
<div class=actions><button class=primary>${esc(r.button ?? (r.ack ? "Give token" : "Approve"))}</button><button type=submit formaction="/approve/${esc(r.id)}/deny" formnovalidate>Deny</button></div></form>
<div class=foot><span>Signed in as ${esc(email)}</span><form method=post action="/approve/signout"><button class=link>Sign out of approvals</button></form></div>`,
    200,
    extra,
    tone === "token" ? "Token request" : "Approval needed",
  );
}

// Sends the human to Google (no account chooser if only one Google account is signed in), returning to /callback with state "ap.*".
async function startGoogle(env: ApprovalEnv, origin: string, id: string): Promise<Response> {
  const state = `ap.${rand()}`;
  const verifier = rand(32) + rand(32);
  await store(env).put(`apstate:${state}`, JSON.stringify({ id, verifier }), 600);
  const challenge = b64u(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
  const g = new URL("https://accounts.google.com/o/oauth2/v2/auth");
  g.search = new URLSearchParams({
    client_id: env.GOOGLE_CLIENT_ID, redirect_uri: `${origin}/callback`, response_type: "code", scope: "openid email",
    state, code_challenge: challenge, code_challenge_method: "S256",
  }).toString();
  return new Response(null, { status: 302, headers: { Location: g.toString(), "cache-control": "no-store" } });
}

// Routes: GET /approve/:id, POST /approve/:id/{start,confirm,deny}, POST /approve/signout. Returns null if not ours.
export async function handleApprovalRequest(req: Request, env: ApprovalEnv): Promise<Response | null> {
  const url = new URL(req.url);

  if (url.pathname === "/approve/signout" && req.method === "POST") {
    const token = cookieValue(req);
    if (token) await store(env).delete(`apsession:${token}`);
    return message("Signed out", "neutral", "You are signed out of approvals. The next approval link will ask you to sign in with Google again.", 200, { "set-cookie": sessionCookie("", 0) });
  }

  const m = url.pathname.match(/^\/approve\/([^/]+)(?:\/(start|confirm|deny))?$/);
  if (!m) return null;
  const [, id, action] = m;
  const r = await load(env, id);
  if (!r) return message("Approval not found", "neutral", "This approval link is invalid, already used, or expired (links last 15 minutes). Ask the assistant to start the action again.", 404);

  if (!action && req.method === "GET") {
    if (r.status === "approved") {
      return shell("Already approved", "ok", `<p class=lead>Approved by ${esc(r.approver ?? "you")}. Tell the assistant to repeat the action.</p>${detailHtml(r)}`);
    }
    if (r.status === "rejected") {
      return shell("Rejected", "neutral", `<p class=lead>Rejected by ${esc(r.approver ?? "you")}. It will not run.</p>${detailHtml(r)}`);
    }
    const session = await getSession(req, env);
    if (session) return reviewPage(env, r, session.email); // signed in: straight to the one-click page
    return startGoogle(env, url.origin, id); // first time (or session ended): Google sign-in, then back here
  }

  if (action === "start" && req.method === "POST") return startGoogle(env, url.origin, id);

  if ((action === "confirm" || action === "deny") && req.method === "POST") {
    const form = await req.formData();
    const nonce = String(form.get("nonce") ?? "");
    const key = `apconfirm:${nonce}`;
    const raw = nonce ? await store(env).get(key) : null;
    const c = raw ? (JSON.parse(raw) as { id: string; email: string }) : null;
    const session = await getSession(req, env);
    // The nonce alone is not enough: the request must also carry the session cookie of the same signed-in person.
    if (!c || c.id !== id || !session || session.email !== c.email) return message("Session expired", "neutral", "Open the approval link again.", 400);
    await store(env).delete(key);
    if (r.status !== "pending") return message("Already decided", "neutral", "This approval was already approved or rejected (perhaps in Slack). Nothing changed.", 409);
    if (action === "deny") {
      // Kept as "rejected" (until it expires) so a waiting call learns it was rejected instead of "not found".
      const d = await decide(env, id, "rejected", c.email);
      if (d.ok) await syncCard(env, r, "rejected");
      return message("Denied", "neutral", "The action was denied and will not run.");
    }
    if (env.APPROVAL_WEB === "off") return message("Approve in Slack", "neutral", "Approvals are made with the Approve button in Slack. This page can only deny.", 403);
    // Enforced here, not in the browser: a request that needs the box ticked is not approved without it.
    if (r.ack && form.get("ack") !== "on") return reviewPage(env, r, c.email, {}, "Tick the box to confirm. Nothing was approved.");
    const d = await decide(env, id, "approved", c.email);
    if (!d.ok) return message("Already decided", "neutral", "This approval was already approved or rejected (perhaps in Slack). Nothing changed.", 409);
    await syncCard(env, r, "approved");
    return shell(r.ack && !r.button ? "Token approved" : "Approved", "ok", `<p class=lead>Approved as ${esc(c.email)}. Tell the assistant to repeat the action. It works once, within 15 minutes.</p>${rowsHtml(r)}`);
  }

  return message("Not allowed", "neutral", "Unsupported request.", 405);
}

// Google redirects here (same /callback as the MCP sign-in) with state "ap.*".
export async function finishApprovalSignIn(req: Request, env: ApprovalEnv): Promise<Response> {
  const url = new URL(req.url);
  const state = url.searchParams.get("state") ?? "";
  const raw = await store(env).get(`apstate:${state}`);
  if (!raw) return message("Sign-in expired", "neutral", "Open the approval link again.", 400);
  await store(env).delete(`apstate:${state}`);
  const { id, verifier } = JSON.parse(raw) as { id: string; verifier: string };
  const code = url.searchParams.get("code");
  if (url.searchParams.get("error") || !code) return message("Sign-in cancelled", "neutral", "Nothing was approved.", 400);

  const tr = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ code, client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET, redirect_uri: `${url.origin}/callback`, grant_type: "authorization_code", code_verifier: verifier }),
  });
  if (!tr.ok) return message("Sign-in failed", "neutral", "Google token exchange failed.", 502);
  const { access_token } = (await tr.json()) as { access_token: string };
  const ur = await fetch("https://openidconnect.googleapis.com/v1/userinfo", { headers: { authorization: `Bearer ${access_token}` } });
  if (!ur.ok) return message("Sign-in failed", "neutral", "Google userinfo failed.", 502);
  const u = (await ur.json()) as { email?: string; email_verified?: boolean };
  const allowed = env.ALLOWED_EMAILS.split(",").map((e) => e.trim().toLowerCase()).filter(Boolean);
  if (!u.email || !u.email_verified || !allowed.includes(u.email.toLowerCase())) return message("Not allowed", "neutral", "This Google account may not approve actions.", 403);

  const r = await load(env, id);
  const cookie = await createSession(env, u.email);
  if (!r) return message("Signed in", "neutral", "You are signed in, but that approval was already used or has expired. Ask the assistant to start the action again.", 404, { "set-cookie": cookie });
  return reviewPage(env, r, u.email, { "set-cookie": cookie });
}
