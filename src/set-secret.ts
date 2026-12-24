// set_secret: store or update a credential in Infisical, with its policy lines (hosts:, approve:, allow:, ask:) and a note.
// The owner asked for this tool; it is the only write path to Infisical. EVERY call needs a human approval with a
// must-tick box, because changing a secret's hosts line decides where its token may be sent: without the approval
// a prompt-injected model could point an existing token at its own server. The value is never shown on the approval
// page, never stored in the approval record (only a hash of the arguments) and never returned.
import { z } from "zod";
import { infisical } from "./infisical";
import { commentHosts, commentPolicy, parseAllow, parseAsk, stripHostsLines, validateHostPattern } from "./hosts";
import { hostAllowed } from "./api-call";
import { isVaultName, vaultGet } from "./vault";
import type { ApprovalSpec } from "./approvals";
import type { Env } from "./server";

const NAME_RE = /^[A-Za-z_][A-Za-z0-9_.\-]{0,127}$/;
const PATH_RE = /^\/([A-Za-z0-9_-]+(\/[A-Za-z0-9_-]+)*)?$/;

export const setSecretInput = {
  name: z.string().regex(NAME_RE).describe("Secret name, e.g. GITHUB_TOKEN (letters, digits, _ . -)"),
  path: z.string().regex(PATH_RE).optional().describe("Folder, one per service, e.g. /github. Created if missing. Default: the folder the secret is already in, else /"),
  environment: z.string().optional().describe("Environment slug (default from config, e.g. dev)"),
  type: z.enum(["token", "oauth2_refresh", "aws"]).optional().describe(
    "token (default): a single value (API key, bearer token, 'user:pass' for basic auth; api_request picks bearer/header/basic/query per call). " +
    "oauth2_refresh: pass oauth2 (stored as JSON; api_request then refreshes access tokens itself). aws: pass aws (stored as JSON; SigV4 signing)."),
  value: z.string().min(1).max(20000).optional().describe("type token: the secret value, or a vault:<name> handle to store a captured value you never saw. Omit when updating only hosts/approval/allow/ask/note: the stored value is then kept. Never pass a placeholder (REPLACE_ME, <token>, unchanged): it is refused."),
  oauth2: z.object({
    client_id: z.string().min(1), client_secret: z.string().optional(), refresh_token: z.string().min(1),
    token_url: z.string().url(), scope: z.string().optional(),
  }).optional().describe("type oauth2_refresh: the token_url host must also be in hosts"),
  aws: z.object({
    access_key_id: z.string().min(1), secret_access_key: z.string().min(1), region: z.string().optional(),
    role_arn: z.string().optional(), external_id: z.string().optional(),
    session_seconds: z.number().int().min(900).max(43200).optional(), session_token: z.string().optional(),
  }).optional().describe("type aws: keys; with role_arn the keys only call sts:AssumeRole (add sts.amazonaws.com or the regional STS host to hosts)"),
  hosts: z.array(z.string()).max(30).optional().describe("Hosts the secret may be sent to, e.g. [\"api.github.com\"] or [\"*.example.com\"]. Required when creating; omit to keep the current list"),
  approval: z.enum(["none", "writes", "all"]).optional().describe("none: only destructive calls need approval; writes: every POST/PUT/PATCH/DELETE does (except allow); all: every call. Omit to keep the current setting"),
  allow: z.array(z.string()).max(30).optional().describe("With approval writes: writes that need no approval, e.g. \"POST api.github.com/repos/*/*/issues\" or \"aws dynamodb:PutItem\". Omit to keep, [] to clear"),
  ask: z.array(z.string()).max(30).optional().describe("Calls with this secret that ALWAYS need the user's approval, whatever approval and allow say, e.g. \"POST api.github.com/user/repos\" (create a repo) or \"aws ec2:RunInstances\". GET/POST/PUT/PATCH/DELETE, * within one path segment. Replaces the whole list: include the current rules (list_secrets shows them). Omit to keep, [] to clear"),
  note: z.string().max(500).optional().describe("Free-text note shown in list_secrets. Omit to keep, \"\" to clear"),
  approval_id: z.string().optional().describe("From an earlier approval_required response, after the user approved it"),
};
const schema = z.object(setSecretInput);
export type SetSecretArgs = z.infer<typeof schema>;

interface Plan {
  scope: { projectId: string; environment: string; secretPath: string };
  existing: string | null; // current comment, null = new secret
  value?: string;          // new value (never shown or returned)
  comment: string;
  hosts: string[];
  approval: "none" | "writes" | "all";
  allow: string[];
  ask: string[];
  warnings: string[];
  spec: ApprovalSpec;
}

const policyName = (c: string) => { const p = commentPolicy(c); return p.approveAll ? "all" : p.approveWrites ? "writes" : "none"; };
const RANK = { none: 0, writes: 1, all: 2 } as const;

// Values an assistant writes when it does not have the real one ("REPLACE_ME", "<token>", "unchanged", "***").
// Storing one silently destroys the real credential, so set_secret refuses them: to keep a value, omit it.
const PLACEHOLDER_WORDS = new Set([
  "replaceme", "replace", "changeme", "change", "placeholder", "todo", "tbd", "fixme", "xxx", "dummy", "fake", "test",
  "example", "sample", "secret", "token", "value", "apikey", "yourtoken", "yourapikey", "yoursecret", "yourkey",
  "insert", "inserttoken", "inserthere", "redacted", "hidden", "masked", "unchanged", "same", "keep", "existing",
  "current", "old", "previous", "none", "null", "undefined", "empty", "na", "notset", "unset", "setme", "fillme",
]);
export function looksLikePlaceholder(v: string): boolean {
  const t = v.trim();
  if (t === "") return true;
  if (/^[<\[{(].*[>\]})]$/s.test(t) && t.length <= 64) return true;  // <token>, [your key], {{TOKEN}}, (secret)
  if (/^([*.x•#-])\1{2,}$/i.test(t)) return true;                     // ***, ..., xxxx, ----
  const w = t.toLowerCase().replace(/[^a-z]/g, "");
  if (t.length <= 40 && PLACEHOLDER_WORDS.has(w)) return true;
  if (t.length <= 40 && /^(your|my|insert|enter|put|paste|add|new|real)(_|-|\s)?\w*(token|key|secret|value|here|password)s?$/i.test(t.replace(/[\s-]/g, "_"))) return true;
  if (/replace[_\s-]?(me|this|with)|change[_\s-]?me|placeholder/i.test(t) && t.length <= 80) return true;
  return false;
}
const PLACEHOLDER_ERR = (what: string) =>
  `${what} looks like a placeholder, not a real credential. Storing it would overwrite the real value. ` +
  "To change only hosts, approval, allow or note, omit value (and oauth2 / aws): the stored value is kept. " +
  "If the real value is missing, ask the user to add it in the Infisical dashboard.";

export async function planSetSecret(env: Env, a: SetSecretArgs): Promise<Plan> {
  const environment = a.environment ?? env.DEFAULT_ENVIRONMENT;
  const base = { projectId: env.INFISICAL_PROJECT_ID, environment };

  // Folder: as given, else where the secret already is (refuse to guess between several), else /.
  let secretPath = a.path;
  if (secretPath === undefined) {
    const paths = await infisical.findSecretPaths(env, a.name, base);
    if (paths.length > 1) throw new Error(`Secret ${a.name} exists in several folders (${paths.join(", ")}); pass path to choose one`);
    secretPath = paths[0] ?? "/";
  }
  const scope = { ...base, secretPath };
  const existing = await infisical.getSecretComment(env, a.name, scope);

  // Not in this folder but somewhere else: say so, instead of inviting a new (duplicate) secret here.
  if (existing === null && a.path !== undefined) {
    const elsewhere = (await infisical.findSecretPaths(env, a.name, base)).filter((x) => x !== secretPath);
    if (elsewhere.length && a.value === undefined && !a.oauth2 && !a.aws) {
      throw new Error(`Secret ${a.name} is not in ${secretPath} but exists in ${elsewhere.join(", ")}; pass that path (or omit path) to update it. Its value is kept when you omit value.`);
    }
  }

  // The value, by type. Only one form may be given.
  const given = [a.value !== undefined, !!a.oauth2, !!a.aws].filter(Boolean).length;
  if (given > 1) throw new Error("Pass only one of value, oauth2 or aws");
  // Config-only update (hosts / approval / allow / note): no value form given for an existing secret. Whatever the
  // type says, the stored value is left exactly as it is (PATCH without secretValue), for token, oauth2 and aws alike.
  const configOnly = existing !== null && given === 0;
  const type = a.type ?? (a.oauth2 ? "oauth2_refresh" : a.aws ? "aws" : "token");
  let value: string | undefined;
  let fromVault: string | undefined;
  const typeRows: ApprovalSpec["rows"] = [];
  if (configOnly) {
    // nothing to build: value stays undefined
  } else if (type === "token") {
    if (a.oauth2 || a.aws) throw new Error(`type token takes value, not ${a.oauth2 ? "oauth2" : "aws"}`);
    if (a.value !== undefined) {
      if (isVaultName(a.value)) {
        const rec = await vaultGet(env, a.value.slice(6));
        if (!rec) throw new Error(`${a.value} does not exist or has expired`);
        value = rec.value; fromVault = a.value;
      } else {
        if (looksLikePlaceholder(a.value)) throw new Error(PLACEHOLDER_ERR("value"));
        value = a.value;
      }
    }
  } else if (type === "oauth2_refresh") {
    if (!a.oauth2) throw new Error("type oauth2_refresh needs oauth2: {client_id, client_secret?, refresh_token, token_url, scope?} (to change only its hosts, approval, allow or note, omit oauth2 and the value is kept)");
    for (const k of ["client_id", "client_secret", "refresh_token"] as const) {
      const v = a.oauth2[k];
      if (v !== undefined && looksLikePlaceholder(v)) throw new Error(PLACEHOLDER_ERR(`oauth2.${k}`));
    }
    const u = new URL(a.oauth2.token_url);
    if (u.protocol !== "https:") throw new Error("oauth2.token_url must be https");
    value = JSON.stringify(Object.fromEntries(Object.entries(a.oauth2).filter(([, v]) => v !== undefined)));
    typeRows.push(["Token URL", a.oauth2.token_url], ["Client id", a.oauth2.client_id], ...(a.oauth2.scope ? [["Scope", a.oauth2.scope] as [string, string]] : []));
  } else {
    if (!a.aws) throw new Error("type aws needs aws: {access_key_id, secret_access_key, region?, role_arn?, ...} (to change only its hosts, approval, allow or note, omit aws and the value is kept)");
    for (const k of ["access_key_id", "secret_access_key", "session_token"] as const) {
      const v = a.aws[k];
      if (v !== undefined && looksLikePlaceholder(v)) throw new Error(PLACEHOLDER_ERR(`aws.${k}`));
    }
    value = JSON.stringify(Object.fromEntries(Object.entries(a.aws).filter(([, v]) => v !== undefined)));
    typeRows.push(["Access key", `...${a.aws.access_key_id.slice(-4)}`], ...(a.aws.region ? [["Region", a.aws.region] as [string, string]] : []), ...(a.aws.role_arn ? [["Role", a.aws.role_arn] as [string, string]] : []));
  }
  if (existing === null && value === undefined) throw new Error(`Secret ${a.name} does not exist in ${secretPath} (${environment}); pass value (or oauth2 / aws) to create it`);
  if (value !== undefined && /^\$\{.*\}$/.test(value.trim())) throw new Error("Secret references (${...}) are not stored: pass the real value");

  // Policy lines: new values where given, the current ones otherwise.
  const old = existing ?? "";
  const hosts = a.hosts !== undefined ? [...new Set(a.hosts.map(validateHostPattern))] : commentHosts(old);
  if (existing === null && hosts.length === 0) throw new Error("Pass hosts: the hosts this secret may be sent to (a secret with no hosts is never sent anywhere)");
  const approval = a.approval ?? policyName(old);
  const allow = a.allow !== undefined
    ? a.allow.map((x) => { const r = parseAllow(x); if (!r) throw new Error(`Invalid allow rule "${x}": use "POST host/path" (POST/PUT/PATCH, * within one segment) or "aws service:Action"`); return r.text; })
    : commentPolicy(old).allow.map((r) => r.text);
  const oldAsk = commentPolicy(old).ask.map((r) => r.text);
  const ask = a.ask !== undefined
    ? [...new Set(a.ask.map((x) => { const r = parseAsk(x); if (!r) throw new Error(`Invalid ask rule "${x}": use "POST host/path" (GET/POST/PUT/PATCH/DELETE, * within one segment) or "aws service:Action"`); return r.text; }))]
    : oldAsk;
  const note = a.note !== undefined ? a.note.trim() : stripHostsLines(old);
  if (/^[ \t]*(hosts|approve|allow|ask)[ \t]*:/im.test(note)) throw new Error("note must not contain hosts:, approve:, allow: or ask: lines; use the hosts, approval, allow and ask fields");
  const comment = [
    ...(hosts.length ? [`hosts: ${hosts.join(", ")}`] : []),
    ...(approval !== "none" ? [`approve: ${approval}`] : []),
    ...allow.map((x) => `allow: ${x}`),
    ...ask.map((x) => `ask: ${x}`),
    ...(note ? [note] : []),
  ].join("\n");

  const warnings: string[] = [];
  if (type === "oauth2_refresh" && a.oauth2 && !hostAllowed(new URL(a.oauth2.token_url).hostname, hosts)) {
    warnings.push(`The token_url host ${new URL(a.oauth2.token_url).hostname} is not in hosts, so api_request cannot refresh tokens; add it`);
  }
  if (type === "aws" && a.aws?.role_arn && !hosts.some((h) => /^sts\./.test(h))) {
    warnings.push("role_arn is set but no STS host (sts.amazonaws.com or sts.<region>.amazonaws.com) is in hosts, so AssumeRole will be refused");
  }
  if (allow.length && approval === "none") warnings.push("allow lines only matter with approval writes");

  // What the human sees. Changes that widen where the token can go, or loosen approvals, are flagged.
  const oldHosts = commentHosts(old);
  const added = hosts.filter((h) => !oldHosts.includes(h));
  const askRemoved = oldAsk.filter((x) => !ask.includes(x));
  const strayAsk = ask.filter((x) => !x.startsWith("aws ") && !hostAllowed(x.split(" ")[1].split("/")[0], hosts));
  if (strayAsk.length) warnings.push(`ask rules for hosts this secret is never sent to have no effect: ${strayAsk.join(", ")}`);
  const loosened = existing !== null && RANK[approval] < RANK[policyName(old) as keyof typeof RANK];
  const rows: ApprovalSpec["rows"] = [
    ["Action", existing === null ? "Create a new secret" : "Update an existing secret"],
    ["Name", a.name], ["Folder", secretPath], ["Environment", environment],
    ["Type", type === "token" ? "token (single value)" : type],
    ["Value", value === undefined
      ? "kept as it is (only the settings below change)"
      : `${existing === null ? "" : "REPLACED, the stored value is overwritten: "}${fromVault ? `from ${fromVault} (never seen by the assistant), ` : ""}${value.length} characters (not shown)`, ...(existing !== null && value !== undefined ? ["warn" as const] : [])] as ApprovalSpec["rows"][number],
    ...typeRows,
    existing !== null && added.length
      ? ["Hosts", `${hosts.join(", ")}\nNEW: ${added.join(", ")} (was: ${oldHosts.join(", ") || "none"})`, "warn"]
      : ["Hosts", hosts.join(", ") || "none (never sent)"],
    loosened ? ["Approval", `${approval} (was ${policyName(old)})`, "warn"] : ["Approval", approval],
    ...(allow.length ? [["Allow", allow.join("\n")] as [string, string]] : []),
    ...(ask.length ? [["Always ask", ask.join("\n")] as [string, string]] : []),
    ...(askRemoved.length ? [["No longer asks", askRemoved.join("\n"), "warn"] as [string, string, "warn"]] : []),
    ...(note ? [["Note", note] as [string, string]] : []),
    ...warnings.map((w) => ["Warning", w, "warn"] as [string, string, "warn"]),
  ];
  const risky = existing !== null && (value !== undefined || added.length > 0 || loosened || askRemoved.length > 0);
  const spec: ApprovalSpec = {
    title: existing === null ? `Store a new credential: ${a.name}` : `Change the credential ${a.name}`,
    headline: `${existing === null ? "Create" : "Update"} ${secretPath === "/" ? "" : secretPath + "/"}${a.name} in ${environment}; it may be sent to ${hosts.join(", ") || "no host"}`,
    risk: risky ? "danger" : "write",
    rows,
    button: "Save secret",
    ack: `Yes, ${existing === null ? "store" : "change"} this credential. I understand the assistant can then use it with the hosts listed.`,
  };
  return { scope, existing, value, comment, hosts, approval, allow, ask, warnings, spec };
}

export async function applySetSecret(env: Env, a: SetSecretArgs, p: Plan) {
  const hide = (e: unknown) => {
    let m = String((e as Error)?.message ?? e);
    if (p.value && p.value.length >= 4) m = m.split(p.value).join("[REDACTED]");
    return new Error(m);
  };
  try {
    if (p.existing === null) {
      if (p.scope.secretPath !== "/") await infisical.ensureFolder(env, p.scope);
      await infisical.createSecret(env, a.name, { ...p.scope, secretValue: p.value!, secretComment: p.comment });
    } else {
      await infisical.updateSecret(env, a.name, { ...p.scope, ...(p.value !== undefined ? { secretValue: p.value } : {}), secretComment: p.comment });
    }
  } catch (e) { throw hide(e); }
  return {
    ok: true, action: p.existing === null ? "created" : "updated", name: a.name, path: p.scope.secretPath, environment: p.scope.environment,
    value_changed: p.value !== undefined, ...(p.existing !== null && p.value === undefined ? { value_kept: true } : {}), hosts: p.hosts, approval: p.approval, ...(p.allow.length ? { allow: p.allow } : {}), ...(p.ask.length ? { ask: p.ask } : {}),
    ...(p.warnings.length ? { warnings: p.warnings } : {}),
  };
}
