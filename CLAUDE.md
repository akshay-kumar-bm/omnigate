# Omnigate (repo universal-api-mcp)

Omnigate: remote MCP server (Cloudflare Worker, TypeScript) that lets Claude call **any HTTPS API or integration**
(GitHub, Jira, Notion, Stripe, Google, ...) using credentials kept in Infisical. The model passes a secret
**name**; the Worker reads the value, adds the auth, calls the API and returns the response with the secret
redacted. The model never sees a token. Sign-in is Google OAuth, limited to `ALLOWED_EMAILS`.

- Name: **Omnigate** (MCP server name `omnigate`, in `src/server.ts`). Repo: `shipengineai/universal-api-mcp` (formerly `infisical-mcp`). The Worker is still named `infisical-mcp`.
- Live URL: `https://infisical-mcp.shipengine-ai.workers.dev` (MCP endpoint: `/mcp`). Google redirect URI: `/callback`.
- Infisical: US cloud (`https://us.infisical.com`), project id in `wrangler.jsonc`, default env `dev`.

## Layout
- `src/index.ts`: wires the OAuth provider (`/mcp`, `/authorize`, `/token`, `/register`) around the MCP server.
- `src/server.ts`: the MCP server and its tools (no Cloudflare-only imports, so it runs under Node for tests).
- `src/api-call.ts`: the `api_request` logic (auth types incl. aws, host check, uploads, redaction, vault refs/capture); `brokerFetch` is the one place a credential is attached, used by all three entry points.
- `src/api-schema.ts`: the zod schema of api_request arguments (shared with run_code so sandbox calls are validated the same way).
- `src/policy.ts`: the ONE approval policy for api_request, run_code and the gateway (destructive patterns, AWS actions, vault host binding, `approve:`/`allow:` lines) and the approval page spec.
- `src/aws.ts`: AWS secrets (JSON, optional role_arn -> AssumeRole), endpoints, building JSON/query calls, classifying every AWS request by action (read/secret/write/destructive), XML->JSON, aws-chunked decoding.
- `src/vault.ts`: session vault (Durable Object, TTL): captured values, `vault:<name>` handles, `{{vault:name}}` substitution, host binding.
- `src/run-code.ts` / `src/broker-rpc.ts`: run_code (journal + pause/replay for approvals; `brokerOp` runs every call; `RunSegment` runs one segment per invocation). Engine: Dynamic Worker via the `LOADER` binding + `Broker` RPC entrypoint (paid plan; binding commented out in wrangler.jsonc) or, without it, QuickJS (`src/quick-run.ts`, free plan; `src/quickjs-wasm.ts` imports the .wasm by file path so wrangler bundles it). broker-rpc.ts is the only file importing cloudflare:workers for this.
- `src/gateway.ts`: open_gateway sessions and the `/gw/...` + AWS-CLI gateway (routed in index.ts before the OAuth provider).
- `src/approval-store.ts` / `src/store-core.ts`: the Durable Object and its Node-testable logic (expiry, sweep).
- `src/memory.ts` / `src/memory-core.ts` / `src/memory-store.ts`: the `memory` tool (input, credential check), its Node-testable logic, and its Durable Object `MemoryStore` (binding `MEMORY_STORE`, no expiry).
- `src/notion-memory.ts`: the memory tool's Notion storage (used when `NOTION_MEMORY_SOURCE` is set): one page per memory in the owner's "Second Brain" database, through `callApi` with `NOTION_TOKEN` and `approvalNeed` (a call that needs approval is refused, never sent). `moveToNotion` copies older Durable Object memories, 10 per call, marks them `moved:` and keeps the originals. Names and projects match by `slug`. Pages with files, images or subpages are never replaced as a whole. Tests: `test/notion-memory.test.ts`.
- `src/destructive.ts`: best-effort detection of destructive api_request calls beyond HTTP DELETE.
- `src/preview.ts`: what the approval page shows for an api_request (pure; decodes Gmail RFC 822 messages; `summarizeRequest`: the summary line, preview table and full body).
- `src/shape.ts`: `sampleOf` (shape of a big value) and `pick` (JSONPath subset) for run_code responses.
- `src/approvals.ts`: approval records (Durable Object `ApprovalStore`, strongly consistent; KV only as a test fallback), the `/approve/*` pages, and the approval Google sign-in via `/callback` (state `ap.*`). Also `awaitDecision` (one long `waitChange` call into the DO, woken by the decision) and `decide` (compare-and-swap).
- `src/slack.ts` / `src/slack-interactions.ts`: optional Slack approvals. Every approval request is also posted as a Block Kit card (Approve / Reject) to `SLACK_APPROVAL_CHANNEL`; `POST /slack/interactions` (routed in index.ts before the OAuth provider) checks Slack's signature, the channel, that the presser is in `SLACK_APPROVER_IDS` and the ack box, then records the decision. Tool calls, run_code and gateway requests wait for the press (`APPROVAL_WAIT_SECONDS`, default 45) and carry on in the same call. Off until all four Slack settings exist. The four settings are read server-side from Infisical folder `/slack` (`SLACK_SECRETS_PATH`; `src/slack-secrets.ts`, one read, cached per isolate, never logged; give them no `hosts:` line), and a Worker var/secret of the same name wins. The deploy workflow uploads any of the four that exist as GitHub Actions secrets (the two IDs may also be Actions variables) as Worker secrets (`--secrets-file`). An approver can also write "ok"/"no" in the approval channel: the message arrives at `POST /slack/events` (`src/slack-events.ts`, signature-checked, approver + approval channel only; a plain message answers the newest pending card, a reply in a card's thread that card; other chatter is ignored; must-tick requests can't be approved this way). Needs `groups:history` (private channel) or `channels:history` plus the `message.groups`/`message.channels` event. `src/slack-reply.ts`: what counts as ok/no, and the bot's short thread replies. There are no DMs; the card @-mentions the approvers. Setup: `docs/slack-approvals.md`.
- `src/temp-token.ts` / `src/guide.ts`: agent-identity token minting; setup/usage text returned by `issue_temp_token` (full guide: `docs/agent-access.md`).
- `src/uploads.ts`: `get_upload_url` (R2 presigned URLs; setup text lives here).
- `src/hosts.ts`: validation and parsing of the `hosts:`, `approve:` and `allow:` comment lines.
- `src/infisical.ts`: thin Infisical REST client (Universal Auth). `getSecretValue` is server-side only.
- `src/logo.ts`: the logo (`assets/logo.svg`, PNG/ICO inlined), served at `/logo.svg`, `/logo.png`, `/favicon.ico` before the OAuth provider, and listed as the MCP server `icons`.
- `src/google-handler.ts`: Google sign-in, consent page, `/callback`. Bad OAuth params return 400, not a crash.
- `wrangler.jsonc`: config vars, the KV binding and the `LOADER` Worker Loader binding (run_code). No separate config file.

## Tools
- **`api_request`** (main): authenticated HTTPS call. `auth_type`: bearer (default), header, basic, query,
  oauth2_refresh, aws. `secret` is always required (an Infisical name or a vault handle `vault:<name>`). `aws`: the secret is JSON
  `{access_key_id, secret_access_key, region?, role_arn?, external_id?, session_seconds?, session_token?}`, detected automatically;
  with role_arn the stored keys only call sts:AssumeRole (STS host must be in `hosts:`). AWS approvals go by action (`classifyAws`).
  `capture: {name: "$.path"}` keeps response values in the session vault; AWS secret-returning reads are captured automatically.
  `oauth2_refresh` (Google, Microsoft, ...): the secret is JSON `{client_id, client_secret?, refresh_token, token_url, scope?}`;
  the Worker posts the refresh token to `token_url` (its host must also be in the secret's `hosts:` line), caches the access
  token per isolate until a minute before expiry, sends it as Bearer and redacts all three values. A secret whose value is
  such JSON is never sent as is: with auth_type left out (or bearer) it uses oauth2_refresh automatically, and any other
  auth_type is refused (`isOAuthSecret`). `auth_type` has no schema default, so "left out" stays visible to the server. Providers that invalidate
  the old refresh token on each refresh are not supported (the server cannot write secrets). Uploads: `multipart` or `body_base64` (5 MB cap), or `body_source` / a multipart file's `source` = the download URL (or key) from `get_upload_url`: the Worker reads the stored file from R2 itself and forwards it (40 MB cap, held in memory); only keys under `tmp/<uuid>/` in our bucket are readable, never other URLs (`fetchStored` in `src/uploads.ts`). Redirects are not followed. A `User-Agent: omnigate` is added when the caller sends none (GitHub answers 403 without one). Upstream timeout is 3 minutes (`TIMEOUT_MS` in `src/api-call.ts`; high-quality image generation needs it).
  Downloads: `save_response: true` stores a 2xx body in R2 (`saveStored`, same `tmp/<uuid>/` keys) and returns a presigned
  download URL instead of the body (40 MB cap; refused if the bytes contain the secret; storage checked before the call).
- `issue_temp_token`: short-lived Infisical token (limited agent identity) for CLIs like aws; ALWAYS needs approval with a
  must-tick "give token" box; refuses lifetimes over 1 h; shows the identity's measured access (read scope, can it write?). The agent identity belongs only to a separate small project (`AGENT_PROJECT_ID`, "cli-secrets"), not the main one: Infisical's plan has no per-folder roles, so a separate project is the only way to limit what a token can read. See `docs/agent-access.md`.
- `get_upload_url`: NO approval by design. Returns a presigned R2 PUT (5 min, signs `If-None-Match: *` so only the first write to the random key succeeds) for the assistant to `curl -T <file>` (the curl also sends a `Content-Type` guessed from the file name, which Notion checks), plus a presigned GET (1 h) to hand to other APIs. Objects live under `tmp/` and a bucket lifecycle rule deletes them after 1 day (the shortest R2 allows); the tool reports whether that rule exists. Needs `R2_ACCOUNT_ID`, `R2_BUCKET` (vars) and `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY` (Worker secrets); until set it returns the setup steps.
- `run_code`: the assistant's JavaScript runs in QuickJS inside the Worker (free plan, ~10 ms CPU: orchestration only; step cap
  `RUN_CODE_MAX_STEPS`) or in a Dynamic Worker with `globalOutbound: null` (paid, `LOADER` binding); either way it can only call
  `api.*`, `aws.call/request`, `vault.*` via the `Broker` RPC stub, which go through `callApi` + `approvalNeed` like api_request.
  A call needing approval pauses the run; the repeat call with approval_id replays journaled calls (no repeats). Never give the
  sandbox env, secrets or a network. Free plan = 50 outbound requests per request: a run caches the Infisical index and secret
  values (`withSecretCache` in api-call.ts), spends at most `RUN_CODE_CALL_BUDGET` (35) live calls per segment; `runCode`
  auto-continues through fresh invocations (`RunSegment` entrypoint, `ctx.exports`, max 8 segments / ~50 s), then returns a
  checkpoint; `resume_run_id` ALONE continues it (journal replays are free; failed calls are retried only when the run's last
  outcome, `run:<id>:last`, was "failed"). Failed runs return `completed_calls`.
  The program (code/secrets/purpose/input) is stored with the run (`run:<id>:src`), so `run_code({resume_run_id, approval_id?})`
  is enough. Responses over 60 KB / `max_bytes` come back `truncated: true` with `body: null`, `body_text`, a `sample`
  (`src/shape.ts`) and a hint; `pick` (JSONPath subset) keeps only some fields. api_request's own body is cut at 5,000,000 characters (`MAX_BODY` in `src/api-call.ts`).
- `open_gateway`: ALWAYS needs approval (tick box). Returns a gateway token (`gwt_...`, max 60 min) for named secrets: HTTP via
  `/gw/<SECRET>/<host>/<path>`, AWS CLI via `AWS_ENDPOINT_URL=<worker>` + gateway key id + token as `AWS_SESSION_TOKEN` (the Worker
  re-signs). Same policy; approvals are bound to session + request so re-running the identical command works after approval.
- `set_secret` (`src/set-secret.ts`, added at the owner's request): create or update a secret with its config: value (or a `vault:<name>`
  handle), type `token`/`oauth2_refresh`/`aws` (the latter two built as the JSON api_request expects), folder (created if missing), `hosts`,
  `approval` none/writes/all, `allow` lines, `ask` lines (calls that always need approval; win over `allow`; `askRule` in `src/hosts.ts`; an unreadable one turns on `approve: writes`), `note`; omitted fields keep the current ones. ALWAYS needs approval with a must-tick box
  (changing `hosts:` decides where a token may go); the page flags new hosts, a replaced value and loosened approval, never shows the
  value, and the approval record holds only the argument hash. Never returns the value. The Infisical identity needs create/edit rights.
  A settings-only update (no value / oauth2 / aws given) never sends a value to Infisical, for every type, so the stored credential is kept.
  Placeholder values (`REPLACE_ME`, `<token>`, `unchanged`, `***`, ...; `looksLikePlaceholder`) are refused, so a model without the real
  value can't overwrite it. A name that lives in another folder is pointed to, not re-created. Tests: `test/set-secret.test.ts`.
- `sync_secrets` (`src/sync-secrets.ts`, added at the owner's request): `action` list/create. Sets up Infisical Secret Syncs so a platform (github, vercel,
  trigger-dev, cloudflare-workers, any other Infisical destination) gets chosen secrets and stays updated; running apps never call the Worker.
  Each sync sends its own folder `/omnigate-syncs/<name>` (`SYNC_ROOT`) holding references to only those secrets; `secretIndex` and `list_secrets` skip
  that folder so names stay unambiguous. Always `disableSecretDeletion: true` (otherwise Infisical deletes the platform's other variables). create ALWAYS
  needs approval with a must-tick box: the platform gets the real value, without hosts limits or approvals. Refuses the Slack settings folder. The
  platform connection is an existing Infisical App Connection or one made from a stored token (`connection_secret`; github, vercel, trigger-dev,
  cloudflare). Never returns values. The Infisical identity needs Secret Syncs and App Connections rights (`SYNC_PERMISSION_HELP`). At most 20 secrets
  per call (free plan: 50 outbound requests). Tests: `test/sync-secrets.test.ts`.
- `memory` (added at the owner's request): one tool, `action` list/get/create/update, for notes kept between conversations. No approval; create never overwrites,
  each memory is in a `project` (default `general`; names are unique per project) and list returns a text tree (`memoryTree`),
  update never creates. Notes go back to the model as plain text and are shared by all `ALLOWED_EMAILS`, so known token formats are refused (`looksLikeCredential`).
  Optional `type`: note/skill/document. In production the memories are pages in the owner's Notion database (`src/notion-memory.ts`); without `NOTION_MEMORY_SOURCE` they are in `MemoryStore`.
  Tests: `test/memory.test.ts`.
- `list_secrets`: name, folder, approved `hosts` and any note per secret (plus the environment once). Never values; no timestamps or other
  metadata, to save tokens. That is the whole tool list (9 tools), kept short for small models. There are deliberately NO tools to
  connect GitHub repos (`connect_repo` was removed at the owner's request; `api_request` covers it),
  delete secrets or memories, list folders/environments or show guides. Do not add them without being asked. All tool results are compact JSON (no indentation).

**Approvals:** destructive `api_request` calls (DELETE, GraphQL delete/archive-style mutations, bodies setting
archived/trashed/deleted true, URLs ending in /trash, /delete, /batchDelete, /emptyTrash or `:delete`, and Gmail send; see `src/destructive.ts`) and every `issue_temp_token`, `set_secret` and `sync_secrets` create need a human: the
first call returns `approval_required` + a link (`src/approvals.ts`); the user signs in with Google once (12 h session cookie), then each link is one click; the repeat
call with `approval_id` runs once, only for the exact same arguments, within 15 minutes. Never bypass or weaken this.
With Slack set up the request is also a Slack card; an approve or reject there is recorded the same way and the waiting call
goes on (approved: it runs once, via the same `checkApproval`; rejected: an error, the record says `rejected`). `APPROVAL_WEB=off`
makes Slack the only way to approve.
The same policy (`src/policy.ts`) covers api_request, every run_code call and every gateway request; also AWS destructive /
always-ask actions (`src/aws.ts`), sending a vault value to a host it was not created for, and `approve: all` (every call).

**Strict mode (per secret):** an `approve:` line in the secret's comment (owner-written, like `hosts:`) makes EVERY write
(POST/PUT/PATCH/DELETE) with it need approval, except `allow: METHOD host/path` lines (POST/PUT/PATCH only, exact host,
whole path, `*` = within one segment, encoded `/` never matches; `commentPolicy` / `writeAllowed` in `src/hosts.ts`,
`writeApprovalReason` in `src/api-call.ts`). Allow lines never waive the destructive patterns. Fail closed: any `approve:`
value turns it on; invalid allow lines are ignored. `list_secrets` shows `approval` and `allow`. The approval page text
comes from `src/preview.ts` (decodes Gmail messages: From/To/Cc/Bcc/Reply-To/Subject/body/attachments; for `drafts/send`
the server reads the draft's headers first).

The approval page (`src/approvals.ts`) is script-free; a request can carry an `ack` checkbox that the server enforces.

**Folders:** secrets live in one Infisical folder per service (`/notion`, `/github`, `/linear`, `/tavily`, `/firecrawl`, `/google`).
`api_request` finds a secret by name in any folder (error if the name exists in several; pass `path`).

**Host binding (deny by default):** a secret can only be sent to the hosts in its own comment, a `hosts: a.com, *.b.com`
line that only the owner writes, in the Infisical dashboard or via `set_secret` (always owner-approved). No built-in list, no config var; no `hosts:` line means never sent. Wildcards need 2
labels and are refused on shared-hosting domains. `${REF}` secret references are never expanded.

## Run
```
npm install --legacy-peer-deps      # flag required by this repo; deps are pinned, keep them pinned
npm run dev                         # wrangler dev; needs .dev.vars (below)
npm run deploy                      # wrangler deploy (needs CLOUDFLARE_API_TOKEN + CLOUDFLARE_ACCOUNT_ID)
```
**Auto-deploy:** every push to `main` runs `.github/workflows/deploy.yml` (install, typecheck, `wrangler deploy`) using
the repo secrets `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`. Merging a PR therefore deploys it. The Worker's
own secrets are not part of a deploy.
`.dev.vars` (git-ignored): `INFISICAL_CLIENT_ID`, `INFISICAL_CLIENT_SECRET`, `GOOGLE_CLIENT_ID`,
`GOOGLE_CLIENT_SECRET`, `PUBLIC_URL=http://localhost:8787`. Production secrets are Worker secrets:
`npx wrangler secret put <NAME>` (pipe the bare value in; no `NAME=` prefix or whitespace).

## Test
`npm test` runs `test/*.test.ts` with Node's test runner (bundled by esbuild, see `scripts/test.mjs`): the store's
waitChange/swap, Slack signature checks and cards, and the Slack approval flow end to end against a fake Slack API and an
in-memory KV. Only Node-safe modules can be tested this way (no `cloudflare:workers` imports). Before pushing run
`npm run typecheck` and `npm test` (the deploy workflow runs both). To exercise `api_request` without OAuth, call
`callApi` from `src/api-call.ts`, or drive the real tools with `createServer` from `src/server.ts` and an in-memory MCP
client (`InMemoryTransport` from `@modelcontextprotocol/client`), in a throwaway script (`npx tsx x.mts`, kept under the
git-ignored `.wrangler/`) using real Infisical credentials from the environment; check status codes and redaction only. Without Infisical credentials, monkeypatch `infisical.getSecretValue`/`findSecretPaths`
and `globalThis.fetch` in the script and pass an in-memory `OAUTH_KV` (no `APPROVAL_STORE`). run_code needs workerd: run a tiny
test entry (exporting `Broker`, calling `runCode`) with `wrangler dev -c <test config>` and a local KV (with `worker_loaders` for
the Dynamic Worker engine, without it for QuickJS). In Node, pass `{ quickjs }` (newQuickJSWASMModuleFromVariant(releaseSync)) to runCode.
Check a deploy with:
- `curl .../.well-known/oauth-authorization-server` returns 200.
- `curl -i .../mcp` returns 401 with `WWW-Authenticate` (no token).
- A bare `/authorize` or `/callback` returns 400 (expected; real clients send params).
The full flow (Google sign-in, tools) can only be checked from a Claude client connected to `/mcp`.

## Rules
- Never print, log or commit secret values or tokens. Report lengths or status codes instead.
- Do not return raw secret values to the MCP client; do not follow redirects in `api_request`.
- Only the owner widens a secret's `hosts:` comment or `ALLOWED_EMAILS`; do not do it unprompted.
- Avoid renaming the Worker: that changes the URL and breaks the Google redirect URI and connectors.
- Develop on the branch you are given; open a draft PR into `main`.
