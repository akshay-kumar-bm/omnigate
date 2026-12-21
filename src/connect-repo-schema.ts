// Input of connect_repo (kept apart from connect-repo.ts so that file has no runtime imports and tests run without a bundle step).
import { z } from "zod";

export const connectRepoInput = {
  repo: z.string().describe("GitHub repo as owner/name, e.g. akshay-kumar-bm/studio"),
  github_secret: z.string().describe("Omnigate secret used to read the repo and open the pull request (its hosts must include api.github.com; it needs the workflow scope to change .github/workflows)"),
  environment: z.string().optional().describe("Infisical environment slug the workflows read (default from config, e.g. dev)"),
  path: z.string().optional().describe("Infisical folder the workflows may read, e.g. /github (default /). Prefer a folder that holds only what the repo needs"),
  secret_names: z.array(z.string()).max(10).optional().describe("Only these secrets of the folder (default: every secret in it)"),
  recursive: z.boolean().optional().describe("Also the folder's subfolders (default false)"),
  branch: z.string().optional().describe("Only workflows running on this exact branch can read (default: the repo's default branch). No wildcards"),
  github_environment: z.string().optional().describe("Instead of branch: only jobs that run in this GitHub deployment environment can read (use with environment protection rules)"),
  workflow: z.string().optional().describe("Existing workflow to add the step to, e.g. .github/workflows/deploy.yml (default: a new example workflow .github/workflows/infisical-secrets.yml)"),
  job: z.string().optional().describe("Job in that workflow (default: its only job)"),
  project_id: z.string().optional().describe("Infisical project (default: Omnigate's main project)"),
  access: z.enum(["folder", "project_viewer"]).optional().describe("folder (default): read-only on the one folder. project_viewer: the built-in viewer role on a whole project; only allowed for a project other than the main one"),
  approval_id: z.string().optional().describe("From an earlier approval_required response, after the user approved it"),
};
