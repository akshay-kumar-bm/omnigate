// set_secret: store or update a credential in Infisical, with its policy lines (hosts:, approve:, allow:) and a note.
// The owner asked for this tool; it is the only write path to Infisical. EVERY call needs a human approval with a
// must-tick box, because changing a secret's hosts line decides where its token may be sent: without the approval
// a prompt-injected model could point an existing token at its own server. The value is never shown on the approval
// page, never stored in the approval record (only a hash of the arguments) and never returned.
import { z } from "zod";
import { infisical } from "./infisical";
import { commentHosts, commentPolicy, parseAllow, stripHostsLines, validateHostPattern } from "./hosts";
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
  value: z.string().min(1).max(20000).optional().describe("type token: the secret value, or a vault:<name> handle to store a captured value you never saw. Omit when updating only hosts/policy/note."),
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
  warnings: string[];
  spec: ApprovalSpec;
}

const policyName = (c: string) => { const p = commentPolicy(c); return p.approveAll ? "all" : p.approveWrites ? "writes" : "none"; };
const RANK = { none: 0, writes: 1, all: 2 } as const;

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

  // The value, by type. Only one form may be given.
  const type = a.type ?? (a.oauth2 ? "oauth2_refresh" : a.aws ? "aws" : "token");
  const given = [a.value !== undefined, !!a.oauth2, !!a.aws].filter(Boolean).length;
  if (given > 1) throw new Error("Pass only one of value, oauth2 or aws");
  let value: string | undefined;
  let fromVault: string | undefined;
  const typeRows: ApprovalSpec["rows"] = [];
  if (type === "token") {
    if (a.oauth2 || a.aws) throw new Error(`type token takes value, not ${a.oauth2 ? "oauth2" : "aws"}`);
    if (a.value !== undefined) {
      if (isVaultName(a.value)) {
        const rec = await vaultGet(env, a.value.slice(6));
        if (!rec) throw new Error(`${a.value} does not exist or has expired`);
        value = rec.value; fromVault = a.value;
      } else value = a.value;
    }
  } else if (type === "oauth2_refresh") {
    if (!a.oauth2) throw new Error("type oauth2_refresh needs oauth2: {client_id, client_secret?, refresh_token, token_url, scope?}");
    const u = new URL(a.oauth2.token_url);
    if (u.protocol !== "https:") throw new Error("oauth2.token_url must be https");
    value = JSON.stringify(Object.fromEntries(Object.entries(a.oauth2).filter(([, v]) => v !== undefined)));
    typeRows.push(["Token URL", a.oauth2.token_url], ["Client id", a.oauth2.client_id], ...(a.oauth2.scope ? [["Scope", a.oauth2.scope] as [string, string]] : []));
  } else {
    if (!a.aws) throw new Error("type aws needs aws: {access_key_id, secret_access_key, region?, role_arn?, ...}");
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
  const note = a.note !== undefined ? a.note.trim() : stripHostsLines(old);
  if (/^[ \t]*(hosts|approve|allow)[ \t]*:/im.test(note)) throw new Error("note must not contain hosts:, approve: or allow: lines; use the hosts, approval and allow fields");
  const comment = [
    ...(hosts.length ? [`hosts: ${hosts.join(", ")}`] : []),
    ...(approval !== "none" ? [`approve: ${approval}`] : []),
    ...allow.map((x) => `allow: ${x}`),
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
  const loosened = existing !== null && RANK[approval] < RANK[policyName(old) as keyof typeof RANK];
  const rows: ApprovalSpec["rows"] = [
    ["Action", existing === null ? "Create a new secret" : "Update an existing secret"],
    ["Name", a.name], ["Folder", secretPath], ["Environment", environment],
    ["Type", type === "token" ? "token (single value)" : type],
    ["Value", value === undefined ? "unchanged" : `${existing === null ? "" : "REPLACED: "}${fromVault ? `from ${fromVault} (never seen by the assistant), ` : ""}${value.length} characters (not shown)`, ...(existing !== null && value !== undefined ? ["warn" as const] : [])] as ApprovalSpec["rows"][number],
    ...typeRows,
    existing !== null && added.length
      ? ["Hosts", `${hosts.join(", ")}\nNEW: ${added.join(", ")} (was: ${oldHosts.join(", ") || "none"})`, "warn"]
      : ["Hosts", hosts.join(", ") || "none (never sent)"],
    loosened ? ["Approval", `${approval} (was ${policyName(old)})`, "warn"] : ["Approval", approval],
    ...(allow.length ? [["Allow", allow.join("\n")] as [string, string]] : []),
    ...(note ? [["Note", note] as [string, string]] : []),
    ...warnings.map((w) => ["Warning", w, "warn"] as [string, string, "warn"]),
  ];
  const risky = existing !== null && (value !== undefined || added.length > 0 || loosened);
  const spec: ApprovalSpec = {
    title: existing === null ? `Store a new credential: ${a.name}` : `Change the credential ${a.name}`,
    headline: `${existing === null ? "Create" : "Update"} ${secretPath === "/" ? "" : secretPath + "/"}${a.name} in ${environment}; it may be sent to ${hosts.join(", ") || "no host"}`,
    risk: risky ? "danger" : "write",
    rows,
    button: "Save secret",
    ack: `Yes, ${existing === null ? "store" : "change"} this credential. I understand the assistant can then use it with the hosts listed.`,
  };
  return { scope, existing, value, comment, hosts, approval, allow, warnings, spec };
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
    value_changed: p.value !== undefined, hosts: p.hosts, approval: p.approval, ...(p.allow.length ? { allow: p.allow } : {}),
    ...(p.warnings.length ? { warnings: p.warnings } : {}),
  };
}
