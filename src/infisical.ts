// Thin Infisical REST client (Universal Auth machine identity).
// Endpoints: v4 secrets (list, and read one value server-side for api_request).
export interface InfisicalEnv {
  INFISICAL_HOST: string;
  INFISICAL_CLIENT_ID: string;
  INFISICAL_CLIENT_SECRET: string;
}

let cached: { token: string; exp: number } | null = null;

async function getToken(env: InfisicalEnv): Promise<string> {
  if (cached && cached.exp > Date.now() + 30_000) return cached.token;
  const r = await fetch(`${env.INFISICAL_HOST}/api/v1/auth/universal-auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ clientId: env.INFISICAL_CLIENT_ID, clientSecret: env.INFISICAL_CLIENT_SECRET }),
  });
  if (!r.ok) throw new Error(`Infisical login failed (${r.status})`);
  const j = (await r.json()) as { accessToken: string; expiresIn: number };
  cached = { token: j.accessToken, exp: Date.now() + j.expiresIn * 1000 };
  return j.accessToken;
}

async function call(env: InfisicalEnv, method: string, path: string, opts: { query?: Record<string, string>; body?: unknown } = {}) {
  const url = new URL(env.INFISICAL_HOST + path);
  for (const [k, v] of Object.entries(opts.query ?? {})) url.searchParams.set(k, v);
  const r = await fetch(url, {
    method,
    headers: {
      authorization: `Bearer ${await getToken(env)}`,
      ...(opts.body ? { "content-type": "application/json" } : {}),
    },
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  const text = await r.text();
  let data: any;
  try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
  if (!r.ok) throw new Error(`Infisical ${method} ${path} -> ${r.status}: ${data?.message ?? text.slice(0, 200)}`);
  return data;
}

// Folder of the references sync_secrets makes (sync-secrets.ts). Left out of name lookup and list_secrets: they repeat the
// names of real secrets.
export const SYNC_ROOT = "/omnigate-syncs";

export const infisical = {
  // Any other Infisical endpoint as Omnigate's own identity (sync_secrets: connections and secret syncs).
  request: call,
  isSyncPath: (path: unknown) => path === SYNC_ROOT || String(path ?? "").startsWith(`${SYNC_ROOT}/`),
  listSecrets: (env: InfisicalEnv, q: { projectId: string; environment: string; secretPath: string; recursive: boolean }) =>
    call(env, "GET", "/api/v4/secrets", {
      query: { ...q, recursive: String(q.recursive), viewSecretValue: "false", expandSecretReferences: "false", includeImports: "false" },
    }),
  // Server-side use only (api_request). The value must never be returned to the MCP client.
  getSecretValue: async (env: InfisicalEnv, name: string, q: { projectId: string; environment: string; secretPath: string }): Promise<{ value: string; comment: string }> => {
    // expandSecretReferences=false: a secret whose value is "${OTHER}" must not resolve to another secret's value.
    const r = await call(env, "GET", `/api/v4/secrets/${encodeURIComponent(name)}`, {
      query: { ...q, type: "shared", viewSecretValue: "true", expandSecretReferences: "false", includeImports: "true" },
    });
    const v = r?.secret?.secretValue;
    if (typeof v !== "string" || v === "") throw new Error(`Secret ${name} has no readable value`);
    return { value: v, comment: String(r.secret.secretComment ?? "") };
  },
  // Write path (set_secret only, always after human approval). The value goes in, never comes back out.
  // The existing secret's comment, read without its value; null if there is no such secret in that folder.
  getSecretComment: async (env: InfisicalEnv, name: string, q: { projectId: string; environment: string; secretPath: string }): Promise<string | null> => {
    try {
      const r = await call(env, "GET", `/api/v4/secrets/${encodeURIComponent(name)}`, {
        query: { ...q, type: "shared", viewSecretValue: "false", expandSecretReferences: "false", includeImports: "false" },
      });
      return String(r?.secret?.secretComment ?? "");
    } catch (e) {
      if (/-> 404/.test(String((e as Error).message))) return null;
      throw e;
    }
  },
  createSecret: (env: InfisicalEnv, name: string, b: { projectId: string; environment: string; secretPath: string; secretValue: string; secretComment: string }) =>
    call(env, "POST", `/api/v4/secrets/${encodeURIComponent(name)}`, { body: { ...b, type: "shared", skipMultilineEncoding: true } }).then(() => undefined),
  updateSecret: (env: InfisicalEnv, name: string, b: { projectId: string; environment: string; secretPath: string; secretValue?: string; secretComment?: string }) =>
    call(env, "PATCH", `/api/v4/secrets/${encodeURIComponent(name)}`, { body: { ...b, type: "shared", skipMultilineEncoding: true } }).then(() => undefined),
  // Creates every missing level of a folder path such as /github or /team/github (an existing folder is fine).
  ensureFolder: async (env: InfisicalEnv, q: { projectId: string; environment: string; secretPath: string }) => {
    const parts = q.secretPath.split("/").filter(Boolean);
    for (let i = 0; i < parts.length; i++) {
      try {
        await call(env, "POST", "/api/v2/folders", { body: { projectId: q.projectId, environment: q.environment, name: parts[i], path: "/" + parts.slice(0, i).join("/") } });
      } catch (e) {
        if (!/-> (400|409)/.test(String((e as Error).message)) || !/exist/i.test(String((e as Error).message))) throw e;
      }
    }
  },
  // Server-side use only (Slack approval settings, slack-secrets.ts): name -> value for the secrets directly in one
  // folder. Values must never be returned to the MCP client.
  listSecretValues: async (env: InfisicalEnv, q: { projectId: string; environment: string; secretPath: string }): Promise<Map<string, string>> => {
    const r = await call(env, "GET", "/api/v4/secrets", {
      query: { ...q, recursive: "false", viewSecretValue: "true", expandSecretReferences: "false", includeImports: "false" },
    });
    const out = new Map<string, string>();
    for (const x of r.secrets ?? []) if (typeof x.secretValue === "string" && x.secretValue) out.set(x.secretKey, x.secretValue);
    return out;
  },
  // Folders of every secret with this exact name (value never requested). Used when a caller omits the path.
  findSecretPaths: async (env: InfisicalEnv, name: string, q: { projectId: string; environment: string }): Promise<string[]> =>
    (await infisical.secretIndex(env, q)).get(name) ?? [],
  // Name -> folders for every secret (one request; values never requested). run_code caches it for a whole run.
  secretIndex: async (env: InfisicalEnv, q: { projectId: string; environment: string }): Promise<Map<string, string[]>> => {
    const r = await call(env, "GET", "/api/v4/secrets", {
      query: { ...q, secretPath: "/", recursive: "true", viewSecretValue: "false", expandSecretReferences: "false", includeImports: "false" },
    });
    const idx = new Map<string, string[]>();
    for (const x of r.secrets ?? []) if (!infisical.isSyncPath(x.secretPath)) idx.set(x.secretKey, [...(idx.get(x.secretKey) ?? []), String(x.secretPath ?? "/")]);
    return idx;
  },
};
