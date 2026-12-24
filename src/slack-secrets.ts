// Loads the Slack approval settings from Infisical, so they live with Omnigate's other credentials and a deploy can
// never erase them. Folder: SLACK_SECRETS_PATH (default /slack) in DEFAULT_ENVIRONMENT, one read for all four:
// SLACK_BOT_TOKEN, SLACK_SIGNING_SECRET, SLACK_APPROVAL_CHANNEL, SLACK_APPROVER_IDS. A Worker variable or secret of the
// same name still wins. Values stay in this isolate's memory (slack.ts) and are never returned or logged.
// Give these secrets no `hosts:` line: then api_request can never send them anywhere.
import { infisical, type InfisicalEnv } from "./infisical";
import { setSlackSettingsFromInfisical, type SlackEnv } from "./slack";

export type SlackLoadEnv = Partial<InfisicalEnv> & { INFISICAL_PROJECT_ID?: string; DEFAULT_ENVIRONMENT?: string; SLACK_SECRETS_PATH?: string };

const KEYS = ["SLACK_BOT_TOKEN", "SLACK_SIGNING_SECRET", "SLACK_APPROVAL_CHANNEL", "SLACK_APPROVER_IDS"] as const;
const FRESH_MS = 10 * 60_000;   // reuse a complete set this long
const RETRY_MS = 60_000;        // after a failure, an incomplete set or a forced refresh, wait at least this long

export const slackSecretsPath = (env: SlackLoadEnv) => env.SLACK_SECRETS_PATH ?? "/slack";

let loadedAt = 0;
let complete = false;
let inflight: Promise<boolean> | null = null;

/** Makes sure the Slack settings are loaded. `refresh`: read Infisical again (rotation), at most once a minute.
 *  Returns true when it read Infisical during this call. Never throws: without settings Slack approvals stay off. */
export async function loadSlackSettings(env: SlackEnv & SlackLoadEnv, opts: { refresh?: boolean } = {}): Promise<boolean> {
  if (KEYS.every((k) => env[k])) return false;
  if (!env.INFISICAL_HOST || !env.INFISICAL_CLIENT_ID || !env.INFISICAL_CLIENT_SECRET || !env.INFISICAL_PROJECT_ID) return false;
  const age = Date.now() - loadedAt;
  if (opts.refresh ? age < RETRY_MS : age < (complete ? FRESH_MS : RETRY_MS)) return false;
  inflight ??= (async () => {
    try {
      const r = await infisical.listSecretValues(env as InfisicalEnv, {
        projectId: env.INFISICAL_PROJECT_ID!, environment: env.DEFAULT_ENVIRONMENT ?? "dev", secretPath: slackSecretsPath(env),
      });
      const v: Record<string, string> = {};
      for (const k of KEYS) if (r.get(k)) v[k] = r.get(k)!.trim();
      setSlackSettingsFromInfisical(v);
      complete = KEYS.every((k) => env[k] || v[k]);
      if (!complete) console.error("slack settings incomplete in Infisical", KEYS.filter((k) => !env[k] && !v[k]).join(","));
    } catch (e) {
      complete = false; // keep whatever was loaded before; try again in a minute
      console.error("slack settings not loaded from Infisical", String((e as Error)?.message ?? e).slice(0, 200));
    }
    loadedAt = Date.now();
    return true;
  })().finally(() => { inflight = null; });
  return inflight;
}

/** Tests only. */
export const resetSlackSettingsCache = () => { loadedAt = 0; complete = false; setSlackSettingsFromInfisical({}); };
