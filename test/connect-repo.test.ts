// connect_repo must trust exactly one repo (and branch or environment), give read-only access to one folder, refuse what it
// cannot do safely before asking the human, open a draft PR without merging, and undo a half-made identity when it fails.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  addSecretsStep, applyConnectRepo, b64decodeUtf8, b64encodeUtf8, newWorkflow, planConnectRepo, privilegePermissions, SECRETS_ACTION,
  type ConnectDeps, type GhResponse,
} from "../src/connect-repo";

const step = { identityId: "IDENTITY_ID", projectId: "p1", environment: "dev", secretPath: "/github", recursive: false, host: "https://us.infisical.com", secretNames: [] as string[] };

interface World {
  repo?: any; sub?: any; files?: Record<string, string>; branches?: string[]; secrets?: string[];
  identities?: { id: string; name: string; authMethods: string[] }[];
  fail?: Record<string, string>; // "METHOD path" -> error message from Infisical
  draftRefused?: boolean;
}

function fake(w: World) {
  const calls: { api: string; method: string; path: string; body?: any }[] = [];
  const files = { ...(w.files ?? {}) };
  const gh = async (method: string, path: string, body?: unknown): Promise<GhResponse> => {
    calls.push({ api: "gh", method, path, body });
    const r = (status: number, json: any): GhResponse => ({ status, json, text: JSON.stringify(json) });
    const p = path.split("?")[0];
    if (method === "GET" && /^\/repos\/[^/]+\/[^/]+$/.test(p)) return w.repo ? r(200, w.repo) : r(404, { message: "Not Found" });
    if (p.endsWith("/actions/oidc/customization/sub")) return w.sub ? r(200, w.sub) : r(404, { message: "Not Found" });
    if (p.includes("/branches/")) return (w.branches ?? []).includes(decodeURIComponent(p.split("/branches/")[1])) ? r(200, {}) : r(404, {});
    if (p.includes("/contents/")) {
      const f = p.split("/contents/")[1];
      return files[f] !== undefined ? r(200, { content: b64encodeUtf8(files[f]) }) : r(404, { message: "Not Found" });
    }
    if (p.includes("/git/ref/heads/")) return r(200, { object: { sha: "base123" } });
    if (method === "POST" && p.endsWith("/git/refs")) return r(201, {});
    if (p === "/graphql") return r(200, { data: { createCommitOnBranch: { commit: { oid: "c0ffee", url: "u" } } } });
    if (method === "POST" && p.endsWith("/pulls")) {
      if (w.draftRefused && (body as any).draft) return { status: 422, json: { message: "Draft pull requests are not supported in this repository" }, text: "Draft pull requests are not supported" };
      return r(201, { html_url: "https://github.com/o/r/pull/7", number: 7 });
    }
    return r(500, { message: `unexpected ${method} ${path}` });
  };
  const inf = async (method: string, path: string, opts: { query?: Record<string, string>; body?: unknown } = {}) => {
    calls.push({ api: "inf", method, path, body: opts.body });
    const key = `${method} ${path}`;
    if (w.fail?.[key]) throw new Error(`Infisical ${key} -> ${w.fail[key]}`);
    if (path === "/api/v1/projects/p1" || path === "/api/v1/projects/p2") return { project: { id: path.split("/").pop(), orgId: "org1", environments: [{ slug: "dev" }, { slug: "prod" }] } };
    if (path === "/api/v4/secrets") return { secrets: (w.secrets ?? []).map((secretKey) => ({ secretKey })) };
    if (path === "/api/v2/organizations/org1/identity-memberships") return { identityMemberships: (w.identities ?? []).map((identity) => ({ identity })) };
    if (method === "POST" && path === "/api/v1/identities") return { identity: { id: "new-id" } };
    return {};
  };
  const deps: ConnectDeps = { gh, inf, infisicalHost: "https://us.infisical.com", defaultEnvironment: "dev", mainProjectId: "p1" };
  return { deps, calls };
}

const repo = { id: 4242, name: "studio", full_name: "akshay-kumar-bm/studio", default_branch: "main", private: true, archived: false, owner: { login: "akshay-kumar-bm" }, permissions: { push: true } };
const base = { repo: "akshay-kumar-bm/studio", github_secret: "GITHUB_TOKEN_AKSHAY", path: "/github" };

test("plan trusts one repo, one branch and the repo id; spec has a must-tick box", async () => {
  const { deps, calls } = fake({ repo, secrets: ["NPM_TOKEN", "DEPLOY_KEY"] });
  const p = await planConnectRepo(deps, base);
  assert.equal(p.subject, "repo:akshay-kumar-bm/studio:ref:refs/heads/main");
  assert.deepEqual(p.claims, { repository: "akshay-kumar-bm/studio", repository_id: "4242" });
  assert.equal(p.audience, "https://github.com/akshay-kumar-bm");
  assert.equal(p.identityName, "github-akshay-kumar-bm-studio");
  assert.deepEqual(p.visibleNames, ["DEPLOY_KEY", "NPM_TOKEN"]);
  assert.equal(p.file.path, ".github/workflows/infisical-secrets.yml");
  assert.ok(p.spec.ack && p.spec.risk === "danger");
  assert.ok(calls.every((c) => c.method === "GET"), "planning only reads");
});

test("plan uses the repo's own OIDC subject prefix and refuses custom subject templates", async () => {
  const a = fake({ repo, sub: { use_default: true, sub_claim_prefix: "repo:akshay-kumar-bm@1/studio@4242" } });
  assert.equal((await planConnectRepo(a.deps, { ...base, github_environment: "production" })).subject, "repo:akshay-kumar-bm@1/studio@4242:environment:production");
  const b = fake({ repo, sub: { use_default: false, include_claim_keys: ["repo", "context"] } });
  await assert.rejects(planConnectRepo(b.deps, base), /custom OIDC subject template/);
});

test("plan refuses unsafe or impossible requests before the approval", async () => {
  const { deps } = fake({ repo, secrets: ["A"], branches: ["omnigate/infisical-dev-github"] });
  await assert.rejects(planConnectRepo(deps, base), /already exists/);
  const d2 = fake({ repo, secrets: ["A"] }).deps;
  await assert.rejects(planConnectRepo(d2, { ...base, branch: "release/*" }), /no wildcards/);
  await assert.rejects(planConnectRepo(d2, { ...base, branch: "main", github_environment: "prod" }), /not both/);
  await assert.rejects(planConnectRepo(d2, { ...base, access: "project_viewer" }), /main project/);
  await assert.rejects(planConnectRepo(d2, { ...base, secret_names: ["B"] }), /not in \/github/);
  await assert.rejects(planConnectRepo(d2, { ...base, environment: "staging" }), /not in project/);
  await assert.rejects(planConnectRepo(d2, { ...base, path: "../x" }), /folder/);
  await assert.rejects(planConnectRepo(fake({ repo: { ...repo, permissions: { push: false } } }).deps, base), /cannot push/);
  await assert.rejects(planConnectRepo(fake({}).deps, base), /not found/);
});

test("plan explains which Infisical permissions are missing", async () => {
  const { deps } = fake({ repo, fail: { "GET /api/v2/organizations/org1/identity-memberships": "403: Forbidden" } });
  await assert.rejects(planConnectRepo(deps, base), /Machine Identity Management/);
});

test("public repos get a pull_request_target warning on the approval page", async () => {
  const { deps } = fake({ repo: { ...repo, private: false } });
  const p = await planConnectRepo(deps, base);
  assert.ok(p.spec.rows.some((r) => r[2] === "warn" && /pull_request_target/.test(r[1])));
});

test("apply: new identity, OIDC, folder-only read privilege, branch, signed commit, draft PR, no merge", async () => {
  const { deps, calls } = fake({ repo, secrets: ["NPM_TOKEN"] });
  const p = await planConnectRepo(deps, { ...base, secret_names: ["NPM_TOKEN"] });
  const r: any = await applyConnectRepo(deps, base, p);
  assert.equal(r.identity.id, "new-id");
  assert.equal(r.pull_request.draft, true);
  const created = calls.find((c) => c.path === "/api/v1/identities")!;
  assert.equal(created.body.role, "no-access");
  const oidc = calls.find((c) => c.path === "/api/v1/auth/oidc-auth/identities/new-id")!;
  assert.equal(oidc.body.boundIssuer, "https://token.actions.githubusercontent.com");
  assert.equal(oidc.body.boundSubject, "repo:akshay-kumar-bm/studio:ref:refs/heads/main");
  assert.equal(oidc.body.accessTokenTTL, 600);
  const member = calls.find((c) => c.path === "/api/v1/projects/p1/memberships/identities/new-id")!;
  assert.deepEqual(member.body.roles, [{ role: "no-access", isTemporary: false }]);
  const priv = calls.find((c) => c.path === "/api/v2/identity-project-additional-privilege")!;
  assert.deepEqual(priv.body.permissions[0].action, ["describeSecret", "readValue"]);
  assert.deepEqual(priv.body.permissions[0].conditions, { environment: { $eq: "dev" }, secretPath: { $eq: "/github" }, secretName: { $in: ["NPM_TOKEN"] } });
  const commit = calls.find((c) => c.path === "/graphql")!;
  const content = b64decodeUtf8(commit.body.variables.input.fileChanges.additions[0].contents);
  assert.match(content, /identity-id: new-id/);
  assert.match(content, /id-token: write/);
  assert.ok(!content.includes("IDENTITY_ID"));
  assert.equal(commit.body.variables.input.expectedHeadOid, "base123");
  const pr = calls.find((c) => c.path.endsWith("/pulls"))!;
  assert.equal(pr.body.draft, true);
  assert.ok(!/claude/i.test(pr.body.body + pr.body.title + commit.body.variables.input.message.headline));
  assert.ok(!calls.some((c) => /merge/.test(c.path)), "never merges");
  assert.ok(!calls.some((c) => c.api === "inf" && /viewSecretValue/.test(JSON.stringify(c.body ?? {})) ), "never reads values");
});

test("apply reuses an existing identity and updates its OIDC settings", async () => {
  const { deps, calls } = fake({ repo, identities: [{ id: "old", name: "github-akshay-kumar-bm-studio", authMethods: ["oidc-auth"] }] });
  const r: any = await applyConnectRepo(deps, base, await planConnectRepo(deps, base));
  assert.equal(r.identity.created, false);
  assert.ok(!calls.some((c) => c.method === "POST" && c.path === "/api/v1/identities"));
  assert.ok(calls.some((c) => c.method === "PATCH" && c.path === "/api/v1/auth/oidc-auth/identities/old"));
});

test("apply deletes the identity it just made when the folder privilege is not available", async () => {
  const { deps, calls } = fake({ repo, fail: { "POST /api/v2/identity-project-additional-privilege": "400: This feature requires a Pro plan, please upgrade" } });
  await assert.rejects(applyConnectRepo(deps, base, await planConnectRepo(deps, base)), /separate small Infisical project[\s\S]*deleted again/);
  assert.ok(calls.some((c) => c.method === "DELETE" && c.path === "/api/v1/identities/new-id"));
  assert.ok(!calls.some((c) => c.path.endsWith("/pulls")));
});

test("apply falls back to a normal PR when drafts are not allowed", async () => {
  const { deps } = fake({ repo, draftRefused: true });
  const r: any = await applyConnectRepo(deps, base, await planConnectRepo(deps, base));
  assert.equal(r.pull_request.draft, false);
});

test("new workflow loads the secrets with OIDC and only prints names", () => {
  const y = newWorkflow(step, ["NPM_TOKEN"]);
  assert.match(y, /method: oidc/);
  assert.match(y, /domain: https:\/\/us\.infisical\.com/);
  assert.ok(y.includes(SECRETS_ACTION));
  assert.match(y, /id-token: write/);
  assert.match(y, /echo "\$n is set"/);
});

test("editing a workflow: job-level permissions get id-token: write and the step goes first", () => {
  const src = [
    "name: CI", "on: push", "jobs:", "  build:", "    runs-on: ubuntu-latest", "    permissions:", "      contents: read",
    "    steps:", "      - uses: actions/checkout@v4", "      - run: npm test", "",
  ].join("\n");
  const { content, job } = addSecretsStep(src, undefined, step);
  assert.equal(job, "build");
  const lines = content.split("\n");
  assert.ok(lines.includes("      id-token: write"));
  const first = lines.indexOf("    steps:") + 1;
  assert.match(lines[first], /^      - name: Load secrets from Infisical/);
  assert.ok(content.indexOf("Infisical/secrets-action") < content.indexOf("actions/checkout"));
});

test("editing a workflow: top-level permissions are copied to the job, none anywhere adds a minimal block", () => {
  const top = ["on: push", "permissions:", "  contents: write", "  pull-requests: write", "jobs:", "  a:", "    runs-on: x", "    steps:", "      - run: echo a", "  b:", "    runs-on: x", "    steps:", "      - run: echo b"].join("\n");
  const r = addSecretsStep(top, "a", step);
  assert.match(r.content, /  a:\n    permissions:\n      contents: write\n      pull-requests: write\n      id-token: write\n/);
  assert.ok(!/  b:\n    permissions/.test(r.content));
  const none = ["on: push", "jobs:", "  a:", "    runs-on: x", "    steps:", "      - run: echo a"].join("\n");
  const n = addSecretsStep(none, undefined, step);
  assert.match(n.content, /  a:\n    permissions:\n      contents: read\n      id-token: write\n/);
  assert.ok(n.warnings.length);
});

test("editing a workflow refuses what it cannot edit safely", () => {
  const two = ["on: push", "jobs:", "  a:", "    steps:", "      - run: a", "  b:", "    steps:", "      - run: b"].join("\n");
  assert.throws(() => addSecretsStep(two, undefined, step), /several jobs/);
  assert.throws(() => addSecretsStep(two, "c", step), /not in the workflow/);
  const reusable = ["on: push", "jobs:", "  a:", "    uses: o/r/.github/workflows/x.yml@main"].join("\n");
  assert.throws(() => addSecretsStep(reusable, undefined, step), /reusable workflow/);
  const readAll = ["on: push", "permissions: read-all", "jobs:", "  a:", "    steps:", "      - run: a"].join("\n");
  assert.throws(() => addSecretsStep(readAll, undefined, step), /by hand/);
  assert.throws(() => addSecretsStep("on: push\njobs:\n\ta:\n", undefined, step), /tabs/);
});

test("recursive access adds subfolder rules; names stay limited", () => {
  const rules = privilegePermissions({ environment: "dev", secretPath: "/github", recursive: true, secretNames: ["A"] });
  assert.deepEqual(rules[1].conditions.secretPath, { $glob: "/github/**" });
  assert.deepEqual(rules[1].conditions.secretName, { $in: ["A"] });
  assert.ok(rules.every((r: any) => !r.action.some((x: string) => ["create", "edit", "delete"].includes(x))));
});
