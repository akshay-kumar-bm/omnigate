// sync_secrets: have Infisical deliver chosen secrets to the platforms that run the owner's code (GitHub Actions, Vercel,
// Trigger.dev, Cloudflare, ...) and keep them up to date there. Omnigate only sets this up, with Infisical's Secret Syncs;
// afterwards Infisical pushes the values itself, so running apps never call this server.
//
// Every sync gets its own folder, /omnigate-syncs/<sync name>, holding references (${dev.openai.OPENAI_API_KEY}) to just the
// chosen secrets, because a sync always sends its whole folder. That folder is hidden from secret lookup (infisical.ts), so
// the copies never make a name ambiguous for api_request.
//
// The platform receives the REAL value and uses it without hosts limits or approvals, so every setup ALWAYS needs a human
// approval with a must-tick box. Values are never returned; only a connection token is read, to hand it to Infisical.
import { z } from "zod";
import { infisical, SYNC_ROOT } from "./infisical";
import { commentHosts, commentPolicy } from "./hosts";
import { loadSecret } from "./api-call";
import { looksLikePlaceholder } from "./set-secret";
import { slackSecretsPath } from "./slack-secrets";
import type { ApprovalSpec } from "./approvals";
import type { Env } from "./server";

const SLUG = /^[a-z0-9]+(-[a-z0-9]+)*$/;
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

export const syncSecretsInput = {
  action: z.enum(["list", "create"]).describe("list: existing syncs with their status, and the platform connections (no approval). create: set up a sync, or add secrets to one that exists"),
  name: z.string().regex(SLUG).max(60).optional().describe("Name of the sync, e.g. my-app-vercel. Required for create. Use the name of an existing sync to add secrets to it"),
  platform: z.string().regex(SLUG).max(60).optional().describe("Infisical's name of the destination: github, vercel, trigger-dev, cloudflare-workers, cloudflare-pages, netlify, railway, render, supabase, gitlab, aws-secrets-manager, ... Required for create"),
  secrets: z.array(z.object({
    name: z.string().describe("Secret name (see list_secrets)"),
    path: z.string().optional().describe("Its folder, only if the name exists in several"),
    as: z.string().regex(ENV_NAME).max(200).optional().describe("Name it gets on the platform (default: the same). GitHub refuses names that start with GITHUB_"),
  })).min(1).max(20).optional().describe("The secrets to send. Only what the app needs. Required for create"),
  destination: z.record(z.string(), z.unknown()).optional().describe(
    "Where they go, as Infisical's destinationConfig for that platform. Required for a new sync. " +
    "github: {owner, repo} (one environment: {scope: \"repository-environment\", owner, repo, env}). " +
    "vercel: {app: <project id prj_...>, appName, teamId, env: production|preview|development}. " +
    "trigger-dev: {projectRef: proj_..., environment: prod|staging|dev|preview}. cloudflare-workers: {scriptId: <worker name>}. " +
    "Look ids up with api_request; for another platform see infisical.com/docs/integrations/secret-syncs/<platform>"),
  connection: z.string().optional().describe("Name of the Infisical connection to the platform (see action list). Optional when there is only one"),
  connection_secret: z.string().optional().describe("If the platform is not connected yet: the stored secret with a token for it, used to create the connection. Works for github (token with Secrets read/write on the repo), vercel, trigger-dev (personal access token tr_pat_...) and cloudflare"),
  account_id: z.string().max(64).optional().describe("Cloudflare account id, only with connection_secret for cloudflare"),
  environment: z.string().optional().describe("Infisical environment the secrets are read from (default from config, e.g. dev)"),
  approval_id: z.string().optional().describe("From an earlier approval_required response, after the user approved it"),
};
const schema = z.object(syncSecretsInput);
export type SyncSecretsArgs = z.infer<typeof schema>;

interface Connection { id: string; name: string; app: string }
interface Sync { id: string; name: string; platform: string; path: string; environment: string; destination: Record<string, unknown>; status?: string; last_synced_at?: string; error?: string }
interface Item { name: string; path: string; as: string; reference: string; exists: boolean }
interface Plan {
  environment: string; folder: string; items: Item[]; platform: string;
  existing?: Sync; destination: Record<string, unknown>;
  connection?: Connection; newConnection?: { app: string; name: string; secret: string };
  spec: ApprovalSpec;
}

export const SYNC_PERMISSION_HELP =
  "Omnigate's Infisical machine identity needs a project role that can manage Secret Syncs, App Connections, secrets and folders " +
  "(the Admin role, or a custom role). The owner sets it in Infisical: Project > Access Control > Machine Identities.";

const explain = (e: unknown): Error => {
  const m = String((e as Error)?.message ?? e);
  return new Error(/-> 403/.test(m) ? `${m}. ${SYNC_PERMISSION_HELP}` : m);
};

// How a stored token becomes an Infisical connection. Other platforms are connected once in the Infisical dashboard.
const CREDENTIALS: Record<string, (token: string, accountId?: string) => { method: string; credentials: Record<string, string> }> = {
  github: (t) => ({ method: "pat", credentials: { personalAccessToken: t } }),
  vercel: (t) => ({ method: "api-token", credentials: { apiToken: t } }),
  "trigger-dev": (t) => ({ method: "api-key", credentials: { apiKey: t } }),
  cloudflare: (t, accountId) => ({ method: "api-token", credentials: { accountId: accountId!, apiToken: t } }),
};
// The connection app of a sync platform: usually the same name, but cloudflare-workers uses cloudflare, aws-... uses aws.
const serves = (app: string, platform: string) => platform === app || platform.startsWith(`${app}-`);

async function connections(env: Env): Promise<Connection[]> {
  const r = await infisical.request(env, "GET", "/api/v1/app-connections", { query: { projectId: env.INFISICAL_PROJECT_ID } });
  return (r.appConnections ?? []).map((c: any) => ({ id: String(c.id), name: String(c.name), app: String(c.app) }));
}

async function syncs(env: Env): Promise<Sync[]> {
  const r = await infisical.request(env, "GET", "/api/v1/secret-syncs", { query: { projectId: env.INFISICAL_PROJECT_ID } });
  return (r.secretSyncs ?? []).map((s: any) => ({
    id: String(s.id), name: String(s.name), platform: String(s.destination), path: String(s.folder?.path ?? ""), environment: String(s.environment?.slug ?? ""),
    destination: s.destinationConfig ?? {},
    ...(s.syncStatus ? { status: String(s.syncStatus) } : {}),
    ...(s.lastSyncedAt ? { last_synced_at: String(s.lastSyncedAt) } : {}),
    ...(s.lastSyncMessage ? { error: String(s.lastSyncMessage).slice(0, 500) } : {}),
  }));
}

export async function listSyncs(env: Env) {
  try {
    const [s, c] = await Promise.all([syncs(env), connections(env)]);
    return { syncs: s.map(({ id: _id, ...rest }) => rest), connections: c.map(({ name, app }) => ({ name, app })) };
  } catch (e) { throw explain(e); }
}

export async function planSync(env: Env, a: SyncSecretsArgs): Promise<Plan> {
  if (!a.name || !a.platform || !a.secrets) throw new Error("name, platform and secrets are required for action create");
  const environment = a.environment ?? env.DEFAULT_ENVIRONMENT;
  const folder = `${SYNC_ROOT}/${a.name}`;
  const warnings: string[] = [];

  // The secrets: names, folders and comments only, never values.
  const listed = await infisical.listSecrets(env, { projectId: env.INFISICAL_PROJECT_ID, environment, secretPath: "/", recursive: true });
  const slackPath = slackSecretsPath(env);
  const items: Item[] = a.secrets.map((want) => {
    const found = (listed.secrets ?? []).filter((s: any) => s.secretKey === want.name && !infisical.isSyncPath(s.secretPath) && (want.path === undefined || s.secretPath === want.path));
    if (!found.length) throw new Error(`Secret ${want.name} not found in ${want.path ?? "any folder"} (environment ${environment})`);
    if (found.length > 1) throw new Error(`Secret ${want.name} exists in several folders (${found.map((s: any) => s.secretPath).join(", ")}); pass path to choose one`);
    const s = found[0], path = String(s.secretPath ?? "/");
    if (path === slackPath) throw new Error(`${want.name} is one of Omnigate's own Slack approval settings and is never sent to another platform`);
    if (want.name.includes(".")) throw new Error(`Secret ${want.name} has a dot in its name, which Infisical references do not support; rename it first`);
    const as = want.as ?? want.name;
    if (!ENV_NAME.test(as)) throw new Error(`${as} is not a valid variable name on the platform; pass as`);
    if (a.platform === "github" && /^GITHUB_/i.test(as)) throw new Error(`GitHub does not allow secret names that start with GITHUB_; pass as for ${want.name}, e.g. ${as.replace(/^GITHUB_/i, "GH_")}`);
    if (!commentHosts(s.secretComment).length) warnings.push(`${want.name} has no hosts line: api_request may never send it anywhere, but this would give it to ${a.platform}`);
    else if (commentPolicy(s.secretComment).approveWrites || commentPolicy(s.secretComment).ask.length) warnings.push(`${want.name} normally needs your approval for some calls; code on ${a.platform} can use it without asking`);
    return { name: want.name, path, as, reference: `\${${[environment, ...path.split("/").filter(Boolean), want.name].join(".")}}`, exists: (listed.secrets ?? []).some((x: any) => x.secretPath === folder && x.secretKey === as) };
  });
  const dup = items.find((x, i) => items.findIndex((y) => y.as === x.as) !== i);
  if (dup) throw new Error(`Two secrets would both be called ${dup.as} on the platform; use as to rename one`);

  let all: Sync[], conns: Connection[];
  try { [all, conns] = await Promise.all([syncs(env), connections(env)]); } catch (e) { throw explain(e); }

  // Adding to an existing sync: only secrets go in; its platform, destination and connection stay as they are.
  const existing = all.find((s) => s.name === a.name);
  if (existing) {
    if (existing.path !== folder) throw new Error(`A sync named ${a.name} already exists but was not made by this tool (it sends the folder ${existing.path}); choose another name`);
    if (existing.platform !== a.platform || existing.environment !== environment) throw new Error(`Sync ${a.name} already exists for ${existing.platform} (environment ${existing.environment}); choose another name`);
    const differs = Object.entries(a.destination ?? {}).find(([k, v]) => JSON.stringify(existing.destination[k]) !== JSON.stringify(v));
    if (differs) throw new Error(`Sync ${a.name} already goes to ${describe(existing.destination)}; choose another name for a different destination`);
  } else if (!a.destination || !Object.keys(a.destination).length) throw new Error("destination is required for a new sync");
  const destination = existing?.destination ?? withDefaults(a.platform, a.destination!);

  let connection: Connection | undefined, newConnection: Plan["newConnection"];
  if (!existing) {
    const fitting = conns.filter((c) => serves(c.app, a.platform!));
    const names = fitting.map((c) => c.name).join(", ");
    if (a.connection) {
      connection = fitting.find((c) => c.name === a.connection);
      if (!connection) throw new Error(`No ${a.platform} connection named ${a.connection}${names ? `; there is: ${names}` : ""}`);
    } else if (a.connection_secret) {
      const app = Object.keys(CREDENTIALS).find((x) => serves(x, a.platform!));
      if (!app) throw new Error(`connection_secret does not work for ${a.platform}: the owner connects it once in Infisical (Project > Integrations > App Connections), then pass its name as connection`);
      if (app === "cloudflare" && !a.account_id) throw new Error("account_id (the Cloudflare account id) is required to connect Cloudflare");
      // Named after the secret, so a repeated call finds the connection instead of making another one.
      const name = `omnigate-${app}-${a.connection_secret.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "")}`.slice(0, 64).replace(/-$/, "");
      connection = fitting.find((c) => c.name === name);
      if (!connection) {
        const { value } = await loadSecret(env, a.connection_secret, { environment });
        if (value.trimStart().startsWith("{") || looksLikePlaceholder(value)) throw new Error(`${a.connection_secret} does not hold a usable ${app} token; the owner must store a real one first`);
        newConnection = { app, name, secret: a.connection_secret };
      }
    } else if (fitting.length === 1) connection = fitting[0];
    else if (fitting.length) throw new Error(`Several ${a.platform} connections exist (${names}); pass connection to choose one`);
    else throw new Error(`Infisical is not connected to ${a.platform} yet. Pass connection_secret with a stored token for it, or the owner connects it once in Infisical (Project > Integrations > App Connections)`);
  }

  const spec: ApprovalSpec = {
    title: existing ? `Send more secrets to ${a.platform}` : `Send secrets to ${a.platform}`,
    risk: "token",
    rows: [
      ["Sync", `${a.name}${existing ? " (exists; secrets are added to it)" : " (new)"}`],
      ["Platform", a.platform],
      ["Goes to", describe(destination)],
      ["Secrets", items.map((i) => `${i.path === "/" ? "" : i.path}/${i.name}${i.as === i.name ? "" : ` as ${i.as}`}`).join("\n")],
      ["Environment", environment],
      ...(existing ? [] : [["Connection", newConnection ? `new: ${newConnection.name}. Infisical will store the token from ${newConnection.secret} and use it for ${newConnection.app}` : connection!.name] as [string, string]]),
      ["Afterwards", "Infisical updates the platform by itself whenever one of these secrets changes. A variable with the same name there is replaced; other variables are kept."],
      ...warnings.map((w) => ["Check", w, "warn"] as ApprovalSpec["rows"][number]),
    ],
    ack: `Yes, give ${a.platform} these real values. I understand code there can use them without asking me again.`,
    button: "Set up sync",
  };
  return { environment, folder, items, platform: a.platform, existing, destination, connection, newConnection, spec };
}

const describe = (d: Record<string, unknown>) => Object.entries(d).map(([k, v]) => `${k}: ${typeof v === "string" ? v : JSON.stringify(v)}`).join(", ");

function withDefaults(platform: string, d: Record<string, unknown>): Record<string, unknown> {
  if (platform === "github" && d.scope === undefined) return { scope: "repository", ...d };
  if (platform === "vercel" && d.scope === undefined) return { scope: "project", ...d };
  return d;
}

// Runs only after approval. Each step can be repeated safely, so a failure half way is fixed by calling again.
export async function applySync(env: Env, a: SyncSecretsArgs, p: Plan) {
  const scope = { projectId: env.INFISICAL_PROJECT_ID, environment: p.environment, secretPath: p.folder };
  try {
    await infisical.ensureFolder(env, scope);
    for (const i of p.items) {
      const body = { ...scope, secretValue: i.reference, secretComment: "Reference made by Omnigate's sync_secrets" };
      // One request per secret: the free plan allows 50 per call.
      await (i.exists ? infisical.updateSecret : infisical.createSecret)(env, i.as, body);
    }
    if (!p.existing) {
      let connectionId = p.connection?.id;
      if (p.newConnection) {
        const { app, name, secret } = p.newConnection;
        const { value } = await loadSecret(env, secret, { environment: p.environment });
        const r = await infisical.request(env, "POST", `/api/v1/app-connections/${app}`, {
          body: { name, projectId: env.INFISICAL_PROJECT_ID, description: "Made by Omnigate's sync_secrets", ...CREDENTIALS[app](value, a.account_id) },
        }).catch((e) => { throw new Error(String((e as Error).message).split(value).join("[REDACTED]")); });
        connectionId = r.appConnection?.id;
      }
      await infisical.request(env, "POST", `/api/v1/secret-syncs/${p.platform}`, {
        body: {
          name: a.name, projectId: env.INFISICAL_PROJECT_ID, connectionId, environment: p.environment, secretPath: p.folder,
          description: "Made by Omnigate's sync_secrets", isAutoSyncEnabled: true,
          // Never delete what the platform already has; without this Infisical removes every variable it does not know.
          syncOptions: { initialSyncBehavior: "overwrite-destination", disableSecretDeletion: true },
          destinationConfig: p.destination,
        },
      });
    }
  } catch (e) { throw explain(e); }
  return {
    ok: true, sync: a.name, platform: p.platform, result: p.existing ? "secrets added" : "created",
    names_on_platform: p.items.map((i) => i.as),
    next_step: "Infisical is sending the values now. Call sync_secrets with action list to see the status." +
      (p.platform === "vercel" ? " Vercel uses new values only after a redeploy." : p.platform === "github" ? " Workflows read them as ${{ secrets.NAME }}." : ""),
  };
}
