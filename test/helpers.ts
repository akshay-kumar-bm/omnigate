// Shared test helpers: an in-memory KV (the approvals store falls back to KV when APPROVAL_STORE is absent),
// a fake Slack API, and signed Slack interaction requests.
export function memoryKV() {
  const m = new Map<string, string>();
  return {
    map: m,
    get: async (k: string) => m.get(k) ?? null,
    put: async (k: string, v: string) => { m.set(k, v); },
    delete: async (k: string) => { m.delete(k); },
  };
}

export const SIGNING_SECRET = "test-signing-secret";
export const CHANNEL = "C0APPROVALS";
export const APPROVER = "U0AKSHAY";

export function testEnv(extra: Record<string, unknown> = {}) {
  return {
    OAUTH_KV: memoryKV(),
    PUBLIC_URL: "https://omnigate.example",
    GOOGLE_CLIENT_ID: "x", GOOGLE_CLIENT_SECRET: "x", ALLOWED_EMAILS: "me@example.com",
    SLACK_BOT_TOKEN: "xoxb-test", SLACK_SIGNING_SECRET: SIGNING_SECRET, SLACK_APPROVAL_CHANNEL: CHANNEL, SLACK_APPROVER_IDS: APPROVER,
    APPROVAL_WAIT_SECONDS: "2",
    ...extra,
  } as any;
}

// Replaces globalThis.fetch with a fake Slack API that records every call.
// conversations.open answers with the DM channel D0DM (or missing_scope with { dms: false }).
export const DM = "D0DM";
export function fakeSlack(opts: { dms?: boolean } = {}) {
  const calls: { url: string; body: any; auth: string | null }[] = [];
  let ts = 1000;
  const original = globalThis.fetch;
  globalThis.fetch = (async (input: any, init?: any) => {
    const url = String(input);
    const body = init?.body ? JSON.parse(String(init.body)) : null;
    calls.push({ url, body, auth: new Headers(init?.headers).get("authorization") });
    const json = (v: unknown) => new Response(JSON.stringify(v), { headers: { "content-type": "application/json" } });
    if (url.endsWith("/conversations.open")) return json(opts.dms === false ? { ok: false, error: "missing_scope" } : { ok: true, channel: { id: DM } });
    if (url.endsWith("/chat.postMessage")) return json({ ok: true, ts: `${ts++}.000100`, channel: body?.channel });
    if (url.startsWith("https://slack.com/api/")) return new Response(JSON.stringify({ ok: true, ts: `${ts++}.000100`, channel: CHANNEL }), { headers: { "content-type": "application/json" } });
    return new Response("not found", { status: 404 });
  }) as typeof fetch;
  return { calls, restore: () => { globalThis.fetch = original; } };
}

async function hmacHex(secret: string, text: string) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(text));
  return [...new Uint8Array(mac)].map((x) => x.toString(16).padStart(2, "0")).join("");
}

export async function slackRequest(payload: unknown, opts: { secret?: string; ts?: number; path?: string } = {}) {
  const body = new URLSearchParams({ payload: JSON.stringify(payload) }).toString();
  const ts = String(opts.ts ?? Math.floor(Date.now() / 1000));
  const sig = `v0=${await hmacHex(opts.secret ?? SIGNING_SECRET, `v0:${ts}:${body}`)}`;
  return new Request(`https://omnigate.example${opts.path ?? "/slack/interactions"}`, {
    method: "POST", body,
    headers: { "content-type": "application/x-www-form-urlencoded", "x-slack-request-timestamp": ts, "x-slack-signature": sig },
  });
}

export function pressPayload(actionId: string, approvalId: string, opts: { user?: string; channel?: string; ack?: boolean } = {}) {
  return {
    type: "block_actions",
    user: { id: opts.user ?? APPROVER },
    channel: { id: opts.channel ?? CHANNEL },
    container: { type: "message", channel_id: opts.channel ?? CHANNEL, message_ts: "1000.000100" },
    actions: [{ action_id: actionId, value: approvalId, type: "button" }],
    state: { values: opts.ack ? { [`ack_${approvalId}`]: { omnigate_ack: { type: "checkboxes", selected_options: [{ value: "on" }] } } } : {} },
  };
}

// A signed Events API request (JSON body), e.g. a DM reply.
export async function slackEventRequest(payload: unknown, opts: { secret?: string; ts?: number; retry?: boolean } = {}) {
  const body = JSON.stringify(payload);
  const ts = String(opts.ts ?? Math.floor(Date.now() / 1000));
  const sig = `v0=${await hmacHex(opts.secret ?? SIGNING_SECRET, `v0:${ts}:${body}`)}`;
  return new Request("https://omnigate.example/slack/events", {
    method: "POST", body,
    headers: { "content-type": "application/json", "x-slack-request-timestamp": ts, "x-slack-signature": sig, ...(opts.retry ? { "x-slack-retry-num": "1" } : {}) },
  });
}

export function dmReply(text: string, opts: { user?: string; channel?: string; thread_ts?: string; bot?: boolean } = {}) {
  return {
    type: "event_callback",
    event: { type: "message", channel_type: "im", channel: opts.channel ?? DM, user: opts.user ?? APPROVER, text, ts: "2000.000100", ...(opts.thread_ts ? { thread_ts: opts.thread_ts } : {}), ...(opts.bot ? { bot_id: "B0BOT" } : {}) },
  };
}

// A message in the approval channel (a private channel: channel_type "group").
export function channelReply(text: string, opts: { user?: string; thread_ts?: string; channel?: string; type?: string } = {}) {
  return {
    type: "event_callback",
    event: { type: "message", channel_type: opts.type ?? "group", channel: opts.channel ?? CHANNEL, user: opts.user ?? APPROVER, text, ts: "3000.000100", ...(opts.thread_ts ? { thread_ts: opts.thread_ts } : {}) },
  };
}
