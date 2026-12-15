# Slack approvals

With Slack set up, every approval request (destructive `api_request` calls, `run_code` steps, gateway requests,
`open_gateway`, `issue_temp_token`, `set_secret`) is also posted to one Slack channel as a card with **Approve** and
**Reject** buttons. You get a Slack notification, tap Approve, and the assistant carries on by itself: the tool call
that asked for the approval waits for your press (45 seconds by default) and then runs the action in that same call.
No link to open, no sign-in, and no "I approved it, go on" message.

If you don't answer within the wait, the call returns `approval_required` as before. Press Approve whenever you like
(within 15 minutes) and tell the assistant; its repeat call also waits for the press if you haven't pressed yet.

Nothing changes until the four settings below exist: without them Omnigate works exactly as before (web link + Google
sign-in only).

## What stays the same

- An approval still works **once**, only for **that exact action** (same fingerprint as before), and expires 15 minutes
  after it was requested (15 minutes after the decision once decided).
- Requests with a must-tick box (tokens, gateway, `set_secret`) show the box on the card. The server refuses Approve
  unless it is ticked; Slack's own "Are you sure?" dialog is only an extra step.
- The web link stays as a fallback (and is the "Full details" link on the card, with the full request body). Set
  `APPROVAL_WEB=off` to make Slack the only way to approve; the page can then still show and deny, not approve.
- If Slack is down or the post fails, the approval still works through the web link.

## Security checks on every button press

`POST /slack/interactions` (src/slack-interactions.ts):

1. Slack's request signature (HMAC-SHA256 with the app's signing secret), at most 5 minutes old.
2. The press came from the approval channel (`SLACK_APPROVAL_CHANNEL`).
3. The person who pressed is in `SLACK_APPROVER_IDS`. Anyone else gets a private "not allowed" note and nothing changes,
   so it is fine if others can see the channel (a private channel is still better).
4. The approval is still pending (a second press, a press after expiry or a press after a web decision changes nothing;
   the decision is a compare-and-swap in the Durable Object).
5. For must-tick requests, the box is ticked in the message's own state.

The card shows only what the web page's rows show (secret name, method, host, path, recipients, etc.), each cut short,
as Slack `plain_text` so nothing in it can ping people or make links. It never shows a secret value or the request
body. Gmail send approvals do show recipients and subject (and a shortened body line), as the web page does.

## Setup (about 10 minutes)

### 1. Create the channel

Create a private channel, e.g. `#omnigate-approvals`, with just you in it. Copy its **channel ID** (open the channel,
click its name, the ID `C...` is at the bottom of the About tab).

### 2. Create the Slack app from this manifest

Go to <https://api.slack.com/apps> → **Create New App** → **From a manifest**, pick your workspace, paste this, and
replace `<PUBLIC_URL>` with your Worker URL (the same value as the `PUBLIC_URL` variable, no trailing slash):

```yaml
display_information:
  name: Omnigate approvals
  description: Approve or reject risky actions Omnigate's assistant wants to take
features:
  bot_user:
    display_name: Omnigate
    always_online: false
oauth_config:
  scopes:
    bot:
      - chat:write
      - groups:history
      - channels:history
      - im:write
      - im:history
  app_home:
    messages_tab_enabled: true
    messages_tab_read_only_enabled: false
settings:
  event_subscriptions:
    request_url: <PUBLIC_URL>/slack/events
    bot_events:
      - message.groups
      - message.channels
      - message.im
  interactivity:
    is_enabled: true
    request_url: <PUBLIC_URL>/slack/interactions
  org_deploy_enabled: false
  socket_mode_enabled: false
  token_rotation_enabled: false
```

Then **Install to Workspace**. `chat:write` posts and updates the cards. `groups:history` (private channel) or
`channels:history` (public channel) with the matching `message.groups` / `message.channels` event lets you approve
by writing *ok* in the channel; `im:write`, `im:history` and `message.im` are only for the optional DMs (below).
Without them the buttons work as before.

### 3. Invite the app to the channel

In the channel, type `/invite @Omnigate` (a bot can only post where it is a member).

### 4. Find your Slack user ID

Click your profile picture → **Profile** → the **⋮** menu → **Copy member ID** (`U...`). Several approvers: list them
separated by commas.

### 5. Store the settings

Pick one place. A value set on the Worker always wins over Infisical.

**GitHub (recommended when you deploy from GitHub):** in the repo, open Settings > Secrets and variables > Actions >
Secrets and add `SLACK_BOT_TOKEN`, `SLACK_SIGNING_SECRET`, `SLACK_APPROVAL_CHANNEL` and `SLACK_APPROVER_IDS` (the two IDs
may go under Variables instead, since they aren't secret). Every deploy uploads them as Worker secrets (`wrangler deploy --secrets-file`), so a deploy can never wipe them. Run the Deploy
workflow once (Actions > Deploy > Run workflow) to apply them without a code change.

**Cloudflare:** add them on the Worker as type **Secret** (not Text) and press Deploy, not "Save version".

**Infisical:** see below.

#### Infisical

Omnigate reads the four settings from Infisical, next to its other credentials, so a deploy never touches them. In the
Infisical dashboard, open the project Omnigate uses, environment `dev` (`DEFAULT_ENVIRONMENT`), and create a folder
`/slack` (another folder: set the `SLACK_SECRETS_PATH` variable). Add these four secrets there:

| Name | Value |
| --- | --- |
| `SLACK_BOT_TOKEN` | Bot User OAuth Token, `xoxb-...` (OAuth & Permissions page) |
| `SLACK_SIGNING_SECRET` | Signing Secret (Basic Information page) |
| `SLACK_APPROVAL_CHANNEL` | `C...` (step 1) |
| `SLACK_APPROVER_IDS` | `U...` (step 4), comma-separated for several people |

Give them **no** `hosts:` comment line: then `api_request` can never send them anywhere, and they are only read
server-side by the approval code. Omnigate reads the whole folder in one call, keeps the values in memory for 10
minutes, and picks up a rotated signing secret or bot token by itself within about a minute.

A Worker variable or secret with the same name wins over Infisical. If you set them in Cloudflare instead
(`npx wrangler secret put SLACK_BOT_TOKEN`, etc.), use type **Secret**: dashboard variables of type Text are replaced on
every deploy, which wipes them.

Optional:

```bash
npx wrangler secret put APPROVAL_WAIT_SECONDS    # how long a call waits for your press: default 45, 0 = don't wait, max 120
npx wrangler secret put APPROVAL_WEB             # "off" = only Slack can approve (the web page can still deny)
```

Infisical values and Worker secrets take effect without a redeploy. The interactivity URL only works once the code with `/slack/interactions` is
deployed (merging to `main` deploys it).

### 6. Try it

Ask the assistant to do something that needs approval, e.g. delete a test Notion page. A card should arrive in the
channel within a second or two. Press Approve and the assistant's call should return the result on its own.

## Approve by writing "ok" in the channel

Instead of pressing the button, an approver can write `ok` in the approval channel (from the phone notification's
Reply box too). `no` rejects.

- A plain message answers the newest waiting card. To answer an older one, reply `ok` in its thread or use its buttons.
  When a plain `ok` leaves an older card waiting, the bot says so in the channel.
- Only short answers count (`ok`, `yes`, `👍`, `no`, `reject`, ...). Other messages in the channel are ignored; an
  unclear reply in a card's thread gets a hint there.
- Requests with a must-tick box (tokens, gateway, `set_secret`) can be rejected this way but approved only on the card.
- The message is checked like a button press: Slack's signature, the approval channel, and the sender must be in
  `SLACK_APPROVER_IDS`.

To turn it on in an existing app (api.slack.com/apps → your app):
1. **OAuth & Permissions** → Bot Token Scopes: add `groups:history` for a private channel (`channels:history` for a
   public one), then **Reinstall to Workspace**. If the reinstall shows a new bot token, update `SLACK_BOT_TOKEN`.
2. **Event Subscriptions**: Request URL `<PUBLIC_URL>/slack/events` (it should show Verified), and under **Subscribe to
   bot events** add `message.groups` (private) or `message.channels` (public). Save.

### Optional: a DM per request

Set the Worker variable `SLACK_APPROVAL_DM=on` to also send each request to every approver as a DM from the bot,
answered the same way (`ok` / `no`, a thread reply for an older one). The channel card then does not @-mention you as
well. Needs `im:write`, `im:history`, the App Home **Messages Tab** and the `message.im` event.

## Notes

- Waiting is one long call into the approvals Durable Object (it wakes on the decision), not polling, so it does not
  use up the free plan's 50 outbound requests per request.
- If an MCP client gives up on tool calls sooner than 45 seconds, lower `APPROVAL_WAIT_SECONDS`.
- `run_code`: when a step needs approval, the run pauses, the card goes out, and the run resumes itself after Approve
  (finished steps are replayed, not repeated). After Reject the run fails at that step; nothing after it runs.
- Gateway (`curl`/`aws` through `open_gateway`): the request is held open for the press; after Reject it gets 403.
