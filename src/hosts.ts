// Approved hosts live in each secret's own comment, as a line `hosts: api.example.com, *.example.com`.
// The owner writes it in the Infisical dashboard, or through set_secret, which always needs the owner's approval
// (tick box) and flags any newly added host, so the model cannot widen them on its own. There is no other source of approvals:
// a secret without a valid `hosts:` line is never sent anywhere.

// Domains where anyone can register a subdomain and read the requests it receives, so a wildcard on them
// would let an attacker-owned site collect tokens. Exact hosts on these are still allowed when named in full.
const SHARED_HOSTING = new Set([
  "workers.dev", "pages.dev", "github.io", "herokuapp.com", "vercel.app", "netlify.app", "ngrok.io", "ngrok.app",
  "ngrok-free.app", "trycloudflare.com", "onrender.com", "fly.dev", "railway.app", "web.app", "firebaseapp.com",
  "glitch.me", "repl.co", "replit.dev", "azurewebsites.net", "cloudfront.net", "amazonaws.com", "appspot.com", "run.app",
]);
const MULTI_PART_SUFFIX = new Set(["co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "co.in", "co.jp", "com.br", "co.nz", "co.za", "com.cn", "com.mx", "com.sg"]);
const PRIVATE_TLD = new Set(["local", "internal", "localhost", "lan", "home", "corp", "test", "invalid", "example"]);
const HOST_RE = /^(\*\.)?([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+([a-z]{2,}|xn--[a-z0-9-]+)$/;

export function validateHostPattern(raw: string): string {
  const p = raw.trim().toLowerCase();
  if (!HOST_RE.test(p)) throw new Error(`Invalid host "${raw}": use a bare hostname like api.example.com (no scheme, path, port or IP) or *.example.com`);
  if (PRIVATE_TLD.has(p.slice(p.lastIndexOf(".") + 1))) throw new Error(`Invalid host "${raw}": internal or reserved domain`);
  if (p.startsWith("*.")) {
    const base = p.slice(2);
    if (base.split(".").length < 2 || MULTI_PART_SUFFIX.has(base) || SHARED_HOSTING.has(base)) {
      throw new Error(`Wildcard "${p}" is too broad (anyone can register a subdomain there); name the exact host instead`);
    }
  }
  return p;
}

const HOSTS_LINE = /^[ \t]*hosts[ \t]*:[ \t]*(.*)$/im;
const HOSTS_LINES = /^[ \t]*hosts[ \t]*:.*$/gim;

// Valid hosts from the comment's first `hosts:` line; invalid entries are ignored.
export function commentHosts(comment: string | undefined | null): string[] {
  const m = (comment ?? "").match(HOSTS_LINE);
  if (!m) return [];
  return m[1].split(/[,\s]+/).filter(Boolean).flatMap((x) => { try { return [validateHostPattern(x)]; } catch { return []; } });
}

// Write policy, also owner-written lines in the same comment:
//   approve: writes                                  every POST/PUT/PATCH/DELETE with this secret needs human approval
//   allow: POST gmail.googleapis.com/gmail/v1/users/me/drafts    except this exact method + host + path
// In an allow path `*` matches within one path segment (never across `/`), and the whole path must match, so
// `/v4/spreadsheets/ID/values/*:append` covers append but not `:clear`. Allow lines cannot waive approval for DELETE
// or the other destructive patterns (destructive.ts); they only waive the general write approval. Any `approve:` line
// turns the policy on, whatever its value, so a typo fails closed. Invalid allow lines are ignored (also fail closed).
//   approve: all                                     every call with this secret, reads included, needs approval (prod)
//   allow: aws dynamodb:PutItem                      AWS: an action (service:Action, `*` allowed in the action) needs no
//                                                    write approval; never waives the always-ask AWS actions
//   ask: POST api.github.com/user/repos              this call always needs approval, with or without an approve: line, and
//                                                    whatever an allow: line says. Any method, GET included; aws works too.
//                                                    An ask: line that cannot be read turns on approve: writes (fail closed).
export interface AllowRule { method: string; host: string; path: RegExp; text: string; aws?: RegExp }
export interface WritePolicy { approveWrites: boolean; approveAll: boolean; allow: AllowRule[]; ask: AllowRule[] }

const APPROVE_LINE = /^[ \t]*approve[ \t]*:/im;
const APPROVE_ALL = /^[ \t]*approve[ \t]*:[ \t]*all\b/im;
const ALLOW_LINES = /^[ \t]*allow[ \t]*:[ \t]*(.*)$/gim;
const ASK_LINES = /^[ \t]*ask[ \t]*:[ \t]*(.*)$/gim;
const POLICY_LINES = /^[ \t]*(hosts|approve|allow|ask)[ \t]*:.*$/gim;

function parseRule(raw: string, methods: string, flags = ""): AllowRule | null {
  const aws = raw.trim().match(/^aws[ \t]+([a-z0-9-]+):([A-Za-z0-9*]+)$/);
  if (aws) {
    const re = new RegExp(`^${aws[1]}:${aws[2].replace(/\*/g, "[A-Za-z0-9]*")}$`);
    return { method: "", host: "", path: /^$/, text: `aws ${aws[1]}:${aws[2]}`, aws: re };
  }
  const m = raw.trim().match(new RegExp(`^(${methods})[ \\t]+([^/\\s]+)(/\\S*)$`, "i"));
  if (!m) return null;
  const host = m[2].toLowerCase();
  if (host.startsWith("*.") || !HOST_RE.test(host)) return null;
  const path = new RegExp(`^${m[3].split("*").map((s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join("[^/]*")}$`, flags);
  return { method: m[1].toUpperCase(), host, path, text: `${m[1].toUpperCase()} ${host}${m[3]}` };
}

export const parseAllow = (raw: string) => parseRule(raw, "POST|PUT|PATCH");
export const parseAsk = (raw: string) => parseRule(raw, "GET|POST|PUT|PATCH|DELETE", "i");

export function commentPolicy(comment: string | undefined | null): WritePolicy {
  const c = comment ?? "";
  const ask = [...c.matchAll(ASK_LINES)].map((m) => parseAsk(m[1]));
  return { approveWrites: APPROVE_LINE.test(c) || ask.includes(null), approveAll: APPROVE_ALL.test(c), ask: ask.filter((r) => r !== null), allow: [...c.matchAll(ALLOW_LINES)].flatMap((m) => parseAllow(m[1]) ?? []) };
}

// Is this write exempted by an allow line? Matched on the URL's path as sent (percent-encoded); a path with an encoded
// slash or backslash never matches, so `*` cannot be stretched across segments.
export function writeAllowed(policy: WritePolicy, method: string, url: URL): boolean {
  if (/%2f|%5c/i.test(url.pathname)) return false;
  const host = url.hostname.toLowerCase();
  return policy.allow.some((r) => !r.aws && r.method === method && r.host === host && r.path.test(url.pathname));
}

export function awsActionAllowed(policy: WritePolicy, service: string, action: string): boolean {
  return policy.allow.some((r) => r.aws?.test(`${service}:${action}`));
}

// Does an ask line name this call? Generous on purpose, unlike allow: encoded characters, doubled or trailing slashes and
// letter case do not get around it.
export function askRule(policy: WritePolicy, method: string, url: URL): AllowRule | undefined {
  const host = url.hostname.toLowerCase(), verb = method === "HEAD" ? "GET" : method;
  let decoded = url.pathname;
  try { decoded = decodeURIComponent(decoded); } catch { /* the raw path is still checked */ }
  const tidy = (p: string) => p.replace(/\/{2,}/g, "/").replace(/(.)\/+$/, "$1");
  const paths = [url.pathname, tidy(url.pathname), decoded, tidy(decoded)];
  return policy.ask.find((r) => !r.aws && r.method === verb && r.host === host && paths.some((p) => r.path.test(p)));
}

export function awsAskRule(policy: WritePolicy, service: string, action: string): AllowRule | undefined {
  return policy.ask.find((r) => r.aws?.test(`${service}:${action}`));
}

export function stripHostsLines(comment: string): string {
  return comment.replace(POLICY_LINES, "").replace(/\n{2,}/g, "\n").trim();
}

