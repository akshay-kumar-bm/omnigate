// connect_repo: lets one GitHub repo's Actions workflows read Infisical secrets with NO secret stored in GitHub.
// It (1) creates or reuses an Infisical machine identity with OIDC auth that trusts only GitHub's signed workflow
// tokens for that repo (subject = repo + branch or deployment environment, plus the repo's numeric id as a claim),
// gives it read-only access to one environment and folder, and (2) opens a pull request in the repo that adds the
// Infisical secrets-action step (method oidc) and `id-token: write` to a workflow. It never merges the PR.
// Granting access to secrets is risky, so the tool ALWAYS needs a human approval with a must-tick box, and no secret
// value is ever read, returned or written to GitHub: the only values in the workflow are IDs, which are not secrets.
// No runtime imports on purpose (only types), so the logic runs in plain Node tests with fake GitHub and Infisical.
import type { ApprovalSpec } from "./approvals";

export const GITHUB_OIDC_ISSUER = "https://token.actions.githubusercontent.com";
// Pinned by commit (tag v1.0.18, which added the project-id input): a moved tag cannot change what runs.
export const SECRETS_ACTION = "Infisical/secrets-action@d2e351f16c6ca20d17c85e6c992e04bdeb64e87d # v1.0.18";
export const TOKEN_TTL_SECONDS = 600; // the action logs in once at the start of the job; 10 minutes is plenty
export const NEW_WORKFLOW_PATH = ".github/workflows/infisical-secrets.yml";

export interface ConnectRepoArgs {
  repo: string;                 // owner/name
  github_secret: string;        // Omnigate secret used to read the repo and open the PR (e.g. GITHUB_TOKEN_AKSHAY)
  environment?: string;         // Infisical environment slug, default from config
  path?: string;                // Infisical folder, default /
  secret_names?: string[];      // only these secrets (default: every secret in the folder)
  recursive?: boolean;          // also subfolders
  branch?: string;              // workflows on this branch only (default: the repo's default branch)
  github_environment?: string;  // or: jobs that run in this GitHub deployment environment
  workflow?: string;            // existing workflow file to add the step to (default: a new example workflow)
  job?: string;                 // job in that workflow (default: its only job)
  project_id?: string;          // Infisical project (default: the main one)
  access?: "folder" | "project_viewer";
  approval_id?: string;
}

export interface GhResponse { status: number; json: any; text: string }
export interface ConnectDeps {
  // A GitHub REST/GraphQL call through Omnigate's own broker (host check, redaction). path is relative to https://api.github.com.
  gh(method: string, path: string, body?: unknown): Promise<GhResponse>;
  // An Infisical call as Omnigate's own identity. Throws "Infisical METHOD path -> status: message" on errors.
  inf(method: string, path: string, opts?: { query?: Record<string, string>; body?: unknown }): Promise<any>;
  infisicalHost: string;
  defaultEnvironment: string;
  mainProjectId: string;
}

export interface ConnectPlan {
  owner: string; name: string; fullName: string; repoId: string; isPrivate: boolean; defaultBranch: string;
  projectId: string; orgId: string; environment: string; secretPath: string; recursive: boolean;
  secretNames: string[];        // requested names ([] = whole folder)
  visibleNames: string[];       // what the identity will be able to read in this folder (names only)
  access: "folder" | "project_viewer";
  subject: string; audience: string; claims: Record<string, string>;
  identityName: string; existingIdentityId: string | null; existingAuthMethods: string[];
  prBranch: string;
  file: { path: string; content: string; created: boolean; job: string };
  warnings: string[];
  spec: ApprovalSpec;
}

const REPO_RE = /^([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))\/([A-Za-z0-9._-]{1,100})$/;
const PATH_RE = /^\/([A-Za-z0-9_-]+(\/[A-Za-z0-9_-]+)*)?$/;
const NAME_RE = /^[A-Za-z_][A-Za-z0-9_.\-]{0,127}$/;
const ENV_RE = /^[A-Za-z0-9_-]{1,64}$/;
const WORKFLOW_RE = /^\.github\/workflows\/[A-Za-z0-9._-]+\.ya?ml$/;
// No glob characters: the identity must trust exactly one branch / environment, never a pattern.
const REF_RE = /^[A-Za-z0-9._\/-]{1,200}$/;
const JOB_RE = /^[A-Za-z_][A-Za-z0-9_-]*$/;

// ---------- small helpers ----------
export function b64encodeUtf8(s: string): string {
  const bytes = new TextEncoder().encode(s);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}
export function b64decodeUtf8(s: string): string {
  const bin = atob(s.replace(/\s+/g, ""));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}
const slugPart = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
const pathSlug = (p: string) => (p === "/" ? "root" : slugPart(p));
const ghErr = (what: string, r: GhResponse) => new Error(`GitHub: ${what} failed (${r.status}): ${String(r.json?.message ?? r.text).slice(0, 300)}`);
const isAlready = (e: unknown) => /already|exists|duplicate|conflict|-> 409/i.test(String((e as Error)?.message ?? e));
const isPlanLimit = (e: unknown) => /plan|upgrade|license|enterprise|pro tier|not available/i.test(String((e as Error)?.message ?? e));
const isForbidden = (e: unknown) => /-> (401|403)/.test(String((e as Error)?.message ?? e));

// What Omnigate's own Infisical identity must be allowed to do, said once in every permission error.
export const PERMISSION_HELP =
  "Omnigate's own Infisical machine identity (the one in INFISICAL_CLIENT_ID) needs, in Infisical: " +
  "(1) Organization > Access Control > Machine Identities > that identity: an organization role that can create and edit machine identities " +
  "(Admin, or a custom role with Machine Identity Management create, edit and delete); " +
  "(2) Project > Access Control > Machine Identities > that identity: the Admin role in the target project, so it can add identities and give them access. " +
  "Nothing was changed by this call. The owner grants these in the Infisical dashboard; Omnigate never changes its own permissions.";

// ---------- workflow editing (block-style YAML, line based; refuses what it cannot edit safely) ----------
const indentOf = (l: string) => l.length - l.trimStart().length;
const isContent = (l: string) => l.trim() !== "" && !l.trimStart().startsWith("#");

export function secretsStepLines(a: { identityId: string; projectId: string; environment: string; secretPath: string; recursive: boolean; host: string; secretName?: string }): string[] {
  return [
    `- name: Load ${a.secretName ? a.secretName : "secrets"} from Infisical (read-only, OIDC)`,
    `  uses: ${SECRETS_ACTION}`,
    `  with:`,
    `    method: oidc`,
    `    identity-id: ${a.identityId}`,
    `    project-id: ${a.projectId}`,
    `    env-slug: ${a.environment}`,
    `    secret-path: ${a.secretPath}`,
    ...(a.secretName ? [`    secret-name: ${a.secretName}`] : []),
    ...(a.recursive ? [`    recursive: true`] : []),
    `    include-imports: false`,
    `    domain: ${a.host}`,
  ];
}

export interface StepSpec { identityId: string; projectId: string; environment: string; secretPath: string; recursive: boolean; host: string; secretNames: string[] }
const stepsFor = (s: StepSpec) =>
  (s.secretNames.length ? s.secretNames : [undefined]).map((n) => secretsStepLines({ ...s, secretName: n }));

// A new workflow that only loads the secrets and checks each one is set (names only, never values).
export function newWorkflow(s: StepSpec, checkNames: string[]): string {
  const steps = stepsFor(s).flat().map((l) => "      " + l);
  const names = checkNames.filter((n) => /^[A-Za-z_][A-Za-z0-9_]*$/.test(n)); // valid env var names only
  return [
    "name: Infisical secrets",
    "# Loads secrets from Infisical at run time with GitHub's OIDC token: no secret is stored in GitHub.",
    "# Copy the \"Load ... from Infisical\" step into any job that needs the secrets (with id-token: write).",
    "on:",
    "  workflow_dispatch:",
    "",
    "permissions:",
    "  contents: read",
    "  id-token: write # lets the job ask GitHub for its signed OIDC token",
    "",
    "jobs:",
    "  secrets:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    ...steps,
    "      - name: Check the secrets are set (names only)",
    "        shell: bash",
    "        run: |",
    names.length
      ? `          for n in ${names.join(" ")}; do if [ -n "\${!n}" ]; then echo "$n is set"; else echo "$n is missing"; exit 1; fi; done`
      : "          echo \"Secrets loaded\"",
    "",
  ].join("\n");
}

interface Block { start: number; end: number } // [start, end) line indexes of a mapping's children

function childBlock(lines: string[], keyLine: number): Block & { indent: number } {
  const parent = indentOf(lines[keyLine]);
  let end = keyLine + 1, indent = -1;
  for (let i = keyLine + 1; i < lines.length; i++) {
    if (!isContent(lines[i])) continue;
    if (indentOf(lines[i]) <= parent && !lines[i].trimStart().startsWith("- ")) break;
    if (indentOf(lines[i]) <= parent && lines[i].trimStart().startsWith("- ") && indentOf(lines[i]) < parent) break;
    if (indent < 0) indent = indentOf(lines[i]);
    end = i + 1;
  }
  return { start: keyLine + 1, end, indent };
}
const keyRe = (k: string) => new RegExp(`^(\\s*)${k.replace(/[-]/g, "\\-")}:(\\s*(#.*)?)?$`);
const keyInline = (k: string) => new RegExp(`^(\\s*)${k.replace(/[-]/g, "\\-")}:\\s*(\\S.*?)\\s*(#.*)?$`);

function findKey(lines: string[], b: Block, indent: number, key: string): { line: number; inline?: string } | null {
  for (let i = b.start; i < b.end; i++) {
    if (!isContent(lines[i]) || indentOf(lines[i]) !== indent) continue;
    const m = lines[i].match(keyRe(key));
    if (m) return { line: i };
    const n = lines[i].match(keyInline(key));
    if (n) return { line: i, inline: n[2] };
  }
  return null;
}

// Adds the secrets step(s) as the first steps of `job` and makes sure the job may request an OIDC token.
// Permissions: a job-level `permissions:` replaces the workflow-level one entirely, so the edit keeps what the job
// had (its own block, else a copy of the workflow's) and adds `id-token: write`. With no permissions anywhere the job
// gets `contents: read` + `id-token: write`, and a warning says so (unlisted permissions become none).
export function addSecretsStep(yaml: string, jobName: string | undefined, s: StepSpec): { content: string; job: string; warnings: string[] } {
  if (/\t/.test(yaml)) throw new Error("The workflow uses tabs; edit it by hand or leave workflow out to get a new workflow file");
  const eol = yaml.includes("\r\n") ? "\r\n" : "\n";
  const lines = yaml.split(/\r?\n/);
  const warnings: string[] = [];
  const whole: Block = { start: 0, end: lines.length };
  const jobsKey = findKey(lines, whole, 0, "jobs");
  if (!jobsKey || jobsKey.inline) throw new Error("Could not find a block-style jobs: section in the workflow; leave workflow out to get a new workflow file");
  const jobs = childBlock(lines, jobsKey.line);
  const jobKeys: { name: string; line: number }[] = [];
  for (let i = jobs.start; i < jobs.end; i++) {
    if (!isContent(lines[i]) || indentOf(lines[i]) !== jobs.indent) continue;
    const m = lines[i].match(/^\s*([A-Za-z_][A-Za-z0-9_-]*):\s*(#.*)?$/);
    if (m) jobKeys.push({ name: m[1], line: i });
  }
  if (!jobKeys.length) throw new Error("No jobs found in the workflow");
  let target = jobName ? jobKeys.find((j) => j.name === jobName) : jobKeys.length === 1 ? jobKeys[0] : undefined;
  if (!target) throw new Error(jobName ? `Job ${jobName} is not in the workflow (jobs: ${jobKeys.map((j) => j.name).join(", ")})` : `The workflow has several jobs (${jobKeys.map((j) => j.name).join(", ")}); pass job`);
  const job = childBlock(lines, target.line);
  if (findKey(lines, job, job.indent, "uses")) throw new Error(`Job ${target.name} calls a reusable workflow (uses:); add the step inside that workflow instead`);
  const stepsKey = findKey(lines, job, job.indent, "steps");
  if (!stepsKey || stepsKey.inline) throw new Error(`Job ${target.name} has no block-style steps: list`);
  let firstItem = -1;
  for (let i = stepsKey.line + 1; i < job.end; i++) {
    if (!isContent(lines[i])) continue;
    if (lines[i].trimStart().startsWith("- ") || lines[i].trim() === "-") { firstItem = i; }
    break;
  }
  if (firstItem < 0) throw new Error(`Could not read the steps of job ${target.name}`);
  const stepIndent = " ".repeat(indentOf(lines[firstItem]));
  if (lines.some((l) => l.includes("Infisical/secrets-action@"))) warnings.push("The workflow already uses Infisical/secrets-action somewhere; check the PR does not load secrets twice");
  const stepLines = stepsFor(s).flat().map((l) => stepIndent + l);

  // Permissions edits, computed on the original line numbers and applied bottom-up below.
  const edits: { at: number; remove: number; insert: string[] }[] = [{ at: firstItem, remove: 0, insert: stepLines }];
  const childPad = " ".repeat(job.indent);
  const jobPerm = findKey(lines, job, job.indent, "permissions");
  const topPerm = findKey(lines, whole, 0, "permissions");
  const blockEntries = (key: { line: number }) => {
    const b = childBlock(lines, key.line);
    const out: { line: number; key: string; text: string }[] = [];
    for (let i = b.start; i < b.end; i++) {
      if (!isContent(lines[i])) continue;
      const m = lines[i].match(/^\s*([a-z-]+):\s*([a-z]+)\s*(#.*)?$/);
      if (!m || indentOf(lines[i]) !== b.indent) throw new Error("Could not read the permissions block; edit it by hand or leave workflow out");
      out.push({ line: i, key: m[1], text: `${m[1]}: ${m[2]}` });
    }
    return { b, out };
  };
  const scalar = (v: string) => v.replace(/^["']|["']$/g, "");
  if (jobPerm) {
    if (jobPerm.inline !== undefined) {
      const v = scalar(jobPerm.inline);
      if (v === "write-all") { /* already includes id-token: write */ }
      else if (v === "{}") edits.push({ at: jobPerm.line, remove: 1, insert: [`${childPad}permissions:`, `${childPad}  id-token: write`] });
      else throw new Error(`Job ${target.name} has permissions: ${jobPerm.inline}; add id-token: write by hand or leave workflow out`);
    } else {
      const { b, out } = blockEntries(jobPerm);
      const pad = " ".repeat(b.indent > 0 ? b.indent : job.indent + 2);
      const idt = out.find((e) => e.key === "id-token");
      if (idt) { if (!/id-token:\s*write/.test(lines[idt.line])) edits.push({ at: idt.line, remove: 1, insert: [`${pad}id-token: write`] }); }
      else edits.push({ at: b.end, remove: 0, insert: [`${pad}id-token: write`] });
    }
  } else if (topPerm) {
    const pad = childPad + "  ";
    if (topPerm.inline !== undefined) {
      const v = scalar(topPerm.inline);
      if (v === "write-all") { /* nothing to add */ }
      else if (v === "{}") edits.push({ at: target.line + 1, remove: 0, insert: [`${childPad}permissions:`, `${pad}id-token: write`] });
      else throw new Error(`The workflow has permissions: ${topPerm.inline}; add id-token: write to job ${target.name} by hand or leave workflow out`);
    } else {
      const { out } = blockEntries(topPerm);
      const kept = out.filter((e) => e.key !== "id-token").map((e) => pad + e.text);
      edits.push({ at: target.line + 1, remove: 0, insert: [`${childPad}permissions:`, ...kept, `${pad}id-token: write`] });
      if (jobKeys.length > 1) warnings.push(`Job ${target.name} gets its own permissions block (a copy of the workflow's plus id-token: write); the other jobs keep the workflow's`);
    }
  } else {
    const pad = childPad + "  ";
    edits.push({ at: target.line + 1, remove: 0, insert: [`${childPad}permissions:`, `${pad}contents: read`, `${pad}id-token: write`] });
    warnings.push(`Job ${target.name} had no permissions block, so it now gets contents: read and id-token: write only; if it pushes, comments or publishes, add those permissions in the PR`);
  }
  edits.sort((x, y) => y.at - x.at);
  for (const e of edits) lines.splice(e.at, e.remove, ...e.insert);
  return { content: lines.join(eol), job: target.name, warnings };
}

// ---------- plan (read-only; runs before the approval) ----------
export async function planConnectRepo(d: ConnectDeps, a: ConnectRepoArgs): Promise<ConnectPlan> {
  const m = a.repo.match(REPO_RE);
  if (!m) throw new Error("repo must be owner/name, e.g. akshay-kumar-bm/studio");
  const environment = a.environment ?? d.defaultEnvironment;
  if (!ENV_RE.test(environment)) throw new Error("Invalid environment slug");
  const secretPath = a.path ?? "/";
  if (!PATH_RE.test(secretPath)) throw new Error("path must be a folder like / or /github");
  const secretNames = [...new Set(a.secret_names ?? [])];
  for (const n of secretNames) if (!NAME_RE.test(n)) throw new Error(`Invalid secret name ${n}`);
  if (secretNames.length > 10) throw new Error("At most 10 secret_names; use a folder for more");
  const access = a.access ?? "folder";
  const projectId = a.project_id ?? d.mainProjectId;
  if (access === "project_viewer" && projectId === d.mainProjectId) {
    throw new Error("access project_viewer would let the repo read every secret in Omnigate's main project, so it is refused there. Use access folder, or put the repo's secrets in a separate small Infisical project and pass its project_id");
  }
  if (access === "project_viewer" && secretNames.length) throw new Error("secret_names only works with access folder");
  if (a.branch && a.github_environment) throw new Error("Pass branch or github_environment, not both");
  if (a.branch && !REF_RE.test(a.branch)) throw new Error("branch must be one exact branch name (no wildcards)");
  if (a.github_environment && !/^[A-Za-z0-9._ -]{1,255}$/.test(a.github_environment)) throw new Error("Invalid github_environment");
  if (a.workflow && !WORKFLOW_RE.test(a.workflow)) throw new Error("workflow must be a file in .github/workflows/, e.g. .github/workflows/ci.yml");
  if (a.job && !JOB_RE.test(a.job)) throw new Error("Invalid job name");
  const recursive = !!a.recursive;

  // GitHub: the repo, who may push, and the exact OIDC subject GitHub will sign.
  const r = await d.gh("GET", `/repos/${m[1]}/${m[2]}`);
  if (r.status === 404) throw new Error(`GitHub: ${a.repo} not found, or ${a.github_secret} cannot see it`);
  if (r.status !== 200) throw ghErr(`reading ${a.repo}`, r);
  const repo = r.json;
  if (repo.archived) throw new Error(`${repo.full_name} is archived`);
  if (repo.permissions && repo.permissions.push === false) throw new Error(`${a.github_secret} cannot push to ${repo.full_name}, so it cannot open the pull request`);
  const owner = String(repo.owner?.login ?? m[1]);
  const fullName = String(repo.full_name ?? a.repo);
  const defaultBranch = String(repo.default_branch ?? "main");
  const branch = a.branch ?? defaultBranch;
  const sub = await d.gh("GET", `/repos/${fullName}/actions/oidc/customization/sub`);
  let prefix = `repo:${fullName}`;
  if (sub.status === 200) {
    if (sub.json?.use_default === false && Array.isArray(sub.json?.include_claim_keys) && sub.json.include_claim_keys.length) {
      throw new Error(`${fullName} uses a custom OIDC subject template (${sub.json.include_claim_keys.join(", ")}); connect_repo only supports GitHub's default subject`);
    }
    if (typeof sub.json?.sub_claim_prefix === "string" && sub.json.sub_claim_prefix.startsWith("repo:")) prefix = sub.json.sub_claim_prefix; // newer repos carry numeric ids
  } else if (sub.status !== 404) throw ghErr("reading the repo's OIDC subject settings", sub);
  const subject = a.github_environment ? `${prefix}:environment:${a.github_environment}` : `${prefix}:ref:refs/heads/${branch}`;
  const claims = { repository: fullName, repository_id: String(repo.id) };
  const audience = `https://github.com/${owner}`;

  // Infisical: the project (and its organization), the environment, and the names the identity will be able to read.
  let project: any;
  try { project = (await d.inf("GET", `/api/v1/projects/${projectId}`))?.project; }
  catch (e) {
    if (!/-> 404/.test(String((e as Error).message))) throw e;
    project = (await d.inf("GET", `/api/v1/workspace/${projectId}`))?.workspace;
  }
  const orgId = String(project?.orgId ?? "");
  if (!orgId) throw new Error(`Could not read Infisical project ${projectId}`);
  const envs: string[] = (project?.environments ?? []).map((x: any) => String(x.slug));
  if (envs.length && !envs.includes(environment)) throw new Error(`Environment ${environment} is not in project ${projectId} (has: ${envs.join(", ")})`);
  const listed = await d.inf("GET", "/api/v4/secrets", {
    query: { projectId, environment, secretPath, recursive: String(recursive), viewSecretValue: "false", expandSecretReferences: "false", includeImports: "false" },
  });
  const inFolder: string[] = [...new Set<string>((listed?.secrets ?? []).map((x: any) => String(x.secretKey)))].sort();
  for (const n of secretNames) if (!inFolder.includes(n)) throw new Error(`Secret ${n} is not in ${secretPath} (${environment})`);
  const visibleNames = secretNames.length ? secretNames : inFolder;

  // Reuse the repo's identity if an earlier run made one (same name), so a second call updates instead of duplicating.
  const identityName = `github-${slugPart(owner)}-${slugPart(String(repo.name ?? m[2]))}`.slice(0, 64);
  let existingIdentityId: string | null = null, existingAuthMethods: string[] = [];
  try {
    const list = await d.inf("GET", `/api/v2/organizations/${orgId}/identity-memberships`, { query: { search: identityName, limit: "100" } });
    const hit = (list?.identityMemberships ?? []).find((x: any) => x?.identity?.name === identityName);
    if (hit) { existingIdentityId = String(hit.identity.id); existingAuthMethods = (hit.identity.authMethods ?? []).map(String); }
  } catch (e) {
    if (isForbidden(e)) throw new Error(`Omnigate's Infisical identity cannot list the organization's machine identities. ${PERMISSION_HELP}`);
    throw e;
  }

  // The pull request: a fresh branch and the workflow change, computed now so the human sees exactly what will be added.
  const prBranch = `omnigate/infisical-${slugPart(environment)}-${pathSlug(secretPath)}`;
  const br = await d.gh("GET", `/repos/${fullName}/branches/${encodeURIComponent(prBranch)}`);
  if (br.status === 200) throw new Error(`Branch ${prBranch} already exists in ${fullName} (an earlier connect_repo PR?). Merge or delete it first`);
  const stepSpec: StepSpec = { identityId: existingIdentityId ?? "IDENTITY_ID", projectId, environment, secretPath, recursive, host: d.infisicalHost, secretNames };
  const warnings: string[] = [];
  let file: ConnectPlan["file"];
  if (a.workflow) {
    const f = await d.gh("GET", `/repos/${fullName}/contents/${a.workflow}?ref=${encodeURIComponent(defaultBranch)}`);
    if (f.status === 404) throw new Error(`${a.workflow} is not in ${fullName} on ${defaultBranch}; leave workflow out to get a new workflow file`);
    if (f.status !== 200 || typeof f.json?.content !== "string") throw ghErr(`reading ${a.workflow}`, f);
    const edited = addSecretsStep(b64decodeUtf8(f.json.content), a.job, stepSpec);
    warnings.push(...edited.warnings);
    file = { path: a.workflow, content: edited.content, created: false, job: edited.job };
  } else {
    const f = await d.gh("GET", `/repos/${fullName}/contents/${NEW_WORKFLOW_PATH}?ref=${encodeURIComponent(defaultBranch)}`);
    if (f.status === 200) throw new Error(`${NEW_WORKFLOW_PATH} already exists in ${fullName}; pass workflow to add the step to a workflow`);
    file = { path: NEW_WORKFLOW_PATH, content: newWorkflow(stepSpec, visibleNames), created: true, job: "secrets" };
  }
  if (a.branch && a.branch !== defaultBranch) warnings.push(`Only workflows running on branch ${a.branch} can read the secrets, not ${defaultBranch}`);
  if (!repo.private) warnings.push(`${fullName} is public. Never use this step in a pull_request_target workflow that runs code from a pull request: that code would run on ${branch} and could read the secrets`);
  if (access === "project_viewer") warnings.push(`access project_viewer: the repo can read EVERY secret in every environment of project ${projectId}, not only ${secretPath}`);
  if (!visibleNames.length) warnings.push(`${secretPath} in ${environment} has no secrets yet`);

  const where = a.github_environment ? `jobs in its GitHub environment "${a.github_environment}"` : `workflows running on branch ${branch}`;
  const rows: ApprovalSpec["rows"] = [
    ["Repository", `${fullName} (${repo.private ? "private" : "PUBLIC"})`, ...(repo.private ? [] : ["warn" as const])] as ApprovalSpec["rows"][number],
    ["Who can read", `Only ${where} of ${fullName}, proven by GitHub's signed OIDC token (subject ${subject}, repository id ${repo.id})`],
    ["Infisical", `project ${projectId}, environment ${environment}, folder ${secretPath}${recursive ? " and its subfolders" : ""}`],
    access === "folder"
      ? ["Secrets it can read", visibleNames.length ? `${visibleNames.length}: ${visibleNames.join(", ")}` : "none yet (folder is empty)"]
      : ["Secrets it can read", `EVERY secret in project ${projectId} (built-in viewer role)`, "warn"],
    ["Access", "Read only: it cannot create, change or delete secrets"],
    ["Token lifetime", `${TOKEN_TTL_SECONDS / 60} minutes per workflow run; nothing long-lived is stored in GitHub`],
    ["Infisical identity", existingIdentityId ? `${identityName} (exists; its OIDC settings and access are updated)` : `${identityName} (new, no organization access)`],
    ["Pull request", `${file.created ? "Adds" : "Edits"} ${file.path} (job ${file.job}) on a new branch ${prBranch}, opened as a draft. Not merged: you merge it`],
    ...warnings.map((w) => ["Warning", w, "warn"] as [string, string, "warn"]),
  ];
  const spec: ApprovalSpec = {
    title: `Let ${fullName}'s workflows read Infisical secrets`,
    headline: `Give GitHub Actions in ${fullName} read-only access to ${access === "folder" ? `${visibleNames.length} secret${visibleNames.length === 1 ? "" : "s"} in ${secretPath}` : `all of project ${projectId}`} (${environment}) and open a PR`,
    risk: "danger",
    rows,
    button: "Connect repo",
    ack: `Yes, let ${where} of ${fullName} read these secrets. I understand anyone who can change those workflows can read them.`,
  };
  return {
    owner, name: String(repo.name ?? m[2]), fullName, repoId: String(repo.id), isPrivate: !!repo.private, defaultBranch,
    projectId, orgId, environment, secretPath, recursive, secretNames, visibleNames, access,
    subject, audience, claims, identityName, existingIdentityId, existingAuthMethods, prBranch, file, warnings, spec,
  };
}

// ---------- apply (after the approval) ----------
export function privilegePermissions(p: Pick<ConnectPlan, "environment" | "secretPath" | "recursive" | "secretNames">) {
  const env = { $eq: p.environment };
  const names = p.secretNames.length ? { secretName: { $in: p.secretNames } } : {};
  const sub = `${p.secretPath === "/" ? "" : p.secretPath}/**`;
  const rules: any[] = [{ subject: "secrets", action: ["describeSecret", "readValue"], conditions: { environment: env, secretPath: { $eq: p.secretPath }, ...names } }];
  if (p.recursive) {
    rules.push({ subject: "secrets", action: ["describeSecret", "readValue"], conditions: { environment: env, secretPath: { $glob: sub }, ...names } });
    rules.push({ subject: "secret-folders", action: ["read"], conditions: { environment: env, secretPath: { $eq: p.secretPath } } });
    rules.push({ subject: "secret-folders", action: ["read"], conditions: { environment: env, secretPath: { $glob: sub } } });
  }
  return rules;
}

export function oidcConfig(p: Pick<ConnectPlan, "subject" | "audience" | "claims">) {
  return {
    oidcDiscoveryUrl: GITHUB_OIDC_ISSUER,
    boundIssuer: GITHUB_OIDC_ISSUER,
    boundAudiences: p.audience,
    boundSubject: p.subject,
    boundClaims: p.claims,
    accessTokenTTL: TOKEN_TTL_SECONDS,
    accessTokenMaxTTL: TOKEN_TTL_SECONDS,
    accessTokenNumUsesLimit: 0,
    accessTokenTrustedIps: [{ ipAddress: "0.0.0.0/0" }, { ipAddress: "::/0" }],
  };
}

const COMMIT_MUTATION = `mutation($input: CreateCommitOnBranchInput!) { createCommitOnBranch(input: $input) { commit { oid url } } }`;

export function prBody(p: ConnectPlan, identityId: string): string {
  return [
    `This lets GitHub Actions in this repo read secrets from Infisical at run time, with no secret stored in GitHub.`,
    ``,
    `Before: a workflow needed secrets copied into GitHub by hand.`,
    ``,
    `After: the job asks GitHub for its signed OIDC token and trades it with Infisical for read-only access to ${p.access === "folder" ? `${p.secretPath} in ${p.environment}${p.secretNames.length ? ` (only ${p.secretNames.join(", ")})` : ""}` : `project ${p.projectId}`}. The token lives ${TOKEN_TTL_SECONDS / 60} minutes. The only values in the workflow are IDs, which are not secrets.`,
    ``,
    `How:`,
    `- Infisical machine identity \`${p.identityName}\` (\`${identityId}\`) uses OIDC auth and only trusts tokens whose subject is \`${p.subject}\` and whose \`repository_id\` is \`${p.repoId}\`.`,
    `- ${p.file.created ? `New workflow \`${p.file.path}\` loads the secrets and checks each name is set (values are masked and never printed).` : `\`${p.file.path}\`, job \`${p.file.job}\`: adds the Infisical step first and \`id-token: write\`.`}`,
    `- The action is pinned to a commit: \`${SECRETS_ACTION}\`.`,
    ...(p.warnings.length ? [``, `Check before merging:`, ...p.warnings.map((w) => `- ${w}`)] : []),
    ``,
    `Opened by Omnigate's connect_repo tool.`,
  ].join("\n");
}

export async function applyConnectRepo(d: ConnectDeps, a: ConnectRepoArgs, p: ConnectPlan) {
  // 1. The identity (new ones get no organization role) and its OIDC trust.
  let identityId = p.existingIdentityId, created = false;
  if (!identityId) {
    try {
      const r = await d.inf("POST", "/api/v1/identities", { body: { name: p.identityName, organizationId: p.orgId, role: "no-access" } });
      identityId = String(r?.identity?.id ?? "");
      if (!identityId) throw new Error("Infisical did not return the new identity's id");
      created = true;
    } catch (e) {
      if (isForbidden(e)) throw new Error(`Omnigate's Infisical identity may not create machine identities. ${PERMISSION_HELP}`);
      throw e;
    }
  }
  const rollback = async (why: unknown, help?: string): Promise<never> => {
    let undone = "";
    if (created) {
      try { await d.inf("DELETE", `/api/v1/identities/${identityId}`); undone = " The identity it had just created was deleted again, so nothing is left behind."; }
      catch { undone = ` It could not delete the identity it had just created (${p.identityName}, ${identityId}); delete it in Infisical.`; }
    }
    throw new Error(`${String((why as Error)?.message ?? why)}${help ? ` ${help}` : ""}${undone}`);
  };
  try {
    const cfg = oidcConfig(p);
    if (p.existingAuthMethods.includes("oidc-auth")) await d.inf("PATCH", `/api/v1/auth/oidc-auth/identities/${identityId}`, { body: cfg });
    else {
      try { await d.inf("POST", `/api/v1/auth/oidc-auth/identities/${identityId}`, { body: cfg }); }
      catch (e) { if (!isAlready(e)) throw e; await d.inf("PATCH", `/api/v1/auth/oidc-auth/identities/${identityId}`, { body: cfg }); }
    }
  } catch (e) { await rollback(e, isForbidden(e) ? PERMISSION_HELP : undefined); }

  // 2. Project access: no project role plus one read-only, folder-scoped privilege (or the viewer role in a small project).
  const role = p.access === "folder" ? "no-access" : "viewer";
  const membership = `/api/v1/projects/${p.projectId}/memberships/identities/${identityId}`;
  try {
    try { await d.inf("POST", membership, { body: { roles: [{ role, isTemporary: false }] } }); }
    catch (e) { if (!isAlready(e)) throw e; await d.inf("PATCH", membership, { body: { roles: [{ role, isTemporary: false }] } }); }
  } catch (e) { await rollback(e, isForbidden(e) ? PERMISSION_HELP : undefined); }
  if (p.access === "folder") {
    const slug = `github-read-${slugPart(p.environment)}-${pathSlug(p.secretPath)}`.slice(0, 60);
    const body = { identityId, projectId: p.projectId, slug, permissions: privilegePermissions(p) };
    try {
      try { await d.inf("POST", "/api/v2/identity-project-additional-privilege", { body }); }
      catch (e) {
        if (!isAlready(e)) throw e;
        const list = await d.inf("GET", "/api/v2/identity-project-additional-privilege", { query: { identityId: identityId!, projectId: p.projectId } });
        const hit = (list?.privileges ?? []).find((x: any) => x?.slug === slug);
        if (!hit) throw e;
        await d.inf("PATCH", `/api/v2/identity-project-additional-privilege/${hit.id}`, { body: { slug, permissions: body.permissions } });
      }
    } catch (e) {
      await rollback(e, isPlanLimit(e)
        ? "Folder-limited access (additional privileges) seems not to be available on this Infisical plan. Either upgrade, or keep the repo's secrets in a separate small Infisical project and call connect_repo with that project_id and access project_viewer."
        : isForbidden(e) ? PERMISSION_HELP : undefined);
    }
  }

  // 3. The pull request: branch from the default branch, one signed (Verified) commit via GraphQL, a draft PR.
  const step = { ...p, identityId: identityId! };
  const content = p.file.content.split("IDENTITY_ID").join(identityId!);
  const partial = (what: string, r?: GhResponse) => {
    const msg = r ? `${what} failed (${r.status}): ${String(r.json?.message ?? r.json?.errors?.[0]?.message ?? r.text).slice(0, 300)}` : what;
    const hint = /workflow/i.test(msg) && /scope|permission|refus/i.test(msg) ? ` ${a.github_secret} needs the workflow scope (classic token) or Workflows: Read and write (fine-grained) to change files in .github/workflows.` : "";
    return new Error(`Infisical access is set up (identity ${p.identityName}, id ${identityId}), but the pull request could not be opened: GitHub ${msg}.${hint} Add this step to the workflow by hand, with permissions id-token: write:\n${secretsStepLines({ ...step, host: d.infisicalHost }).join("\n")}`);
  };
  const ref = await d.gh("GET", `/repos/${p.fullName}/git/ref/heads/${encodeURIComponent(p.defaultBranch)}`);
  if (ref.status !== 200) throw partial(`reading ${p.defaultBranch}`, ref);
  const baseSha = String(ref.json?.object?.sha);
  const mk = await d.gh("POST", `/repos/${p.fullName}/git/refs`, { ref: `refs/heads/${p.prBranch}`, sha: baseSha });
  if (mk.status !== 201) throw partial(`creating branch ${p.prBranch}`, mk);
  const commit = await d.gh("POST", "/graphql", {
    query: COMMIT_MUTATION,
    variables: { input: {
      branch: { repositoryNameWithOwner: p.fullName, branchName: p.prBranch },
      message: { headline: `Load Infisical secrets in GitHub Actions with OIDC`, body: `Read-only access to ${p.secretPath} (${p.environment}) for ${p.subject}; no secret stored in GitHub.` },
      fileChanges: { additions: [{ path: p.file.path, contents: b64encodeUtf8(content) }] },
      expectedHeadOid: baseSha,
    } },
  });
  if (commit.status !== 200 || commit.json?.errors?.length || !commit.json?.data?.createCommitOnBranch?.commit?.oid) throw partial("committing the workflow change", commit);
  const prReq = { title: "Load Infisical secrets in GitHub Actions with OIDC", head: p.prBranch, base: p.defaultBranch, body: prBody(p, identityId!), draft: true };
  let pr = await d.gh("POST", `/repos/${p.fullName}/pulls`, prReq);
  let draft = true;
  if (pr.status === 422 && /draft/i.test(pr.text)) { pr = await d.gh("POST", `/repos/${p.fullName}/pulls`, { ...prReq, draft: false }); draft = false; } // drafts need a paid plan on private repos
  if (pr.status !== 201) throw partial("opening the pull request", pr);
  return {
    ok: true,
    identity: { name: p.identityName, id: identityId, created },
    access: p.access === "folder" ? { project_id: p.projectId, environment: p.environment, path: p.secretPath, recursive: p.recursive, secrets: p.visibleNames } : { project_id: p.projectId, role: "viewer" },
    trusts: { subject: p.subject, repository_id: p.repoId, audience: p.audience },
    pull_request: { url: pr.json?.html_url, number: pr.json?.number, branch: p.prBranch, draft, file: p.file.path, job: p.file.job, commit: commit.json.data.createCommitOnBranch.commit.oid },
    ...(p.warnings.length ? { warnings: p.warnings } : {}),
    next_step: "Ask the user to review and merge the pull request. Nothing reads the secrets until a workflow with the step runs.",
  };
}
