# Phone approvals (ntfy)

Every approval request can also arrive as a phone notification with **Approve** and **Reject** buttons in the
notification itself. A tap decides it; the waiting tool call then carries on, exactly as with a Slack press.
It uses [ntfy](https://ntfy.sh), a free push-notification app (Android and iPhone). Slack and the web page keep working.

## Set up

1. Install **ntfy** on your phone (Play Store or App Store).
2. Pick a topic name that nobody can guess, e.g. `omnigate-` followed by 24 random letters and digits.
   Treat it like a password: anyone who knows it can read the notifications and press their buttons.
3. In the app, tap **+**, enter the topic name, keep the server `https://ntfy.sh`, and subscribe.
4. In the GitHub repo, open **Settings > Secrets and variables > Actions > Secrets** and add `NTFY_TOPIC` with that name.
   Then run **Actions > Deploy > Run workflow** (or merge anything to `main`). Every deploy uploads it as a Worker secret.
   Optional: `NTFY_SERVER` (your own ntfy server) and `NTFY_TOKEN` (an access token for a protected topic).

## How it works

- `requestApproval` (src/approvals.ts) creates two random keys per request (one per button), stores only their hashes
  on the approval record, and publishes the notification (src/ntfy.ts) with two `http` actions:
  `POST <PUBLIC_URL>/ntfy/<approval id>/<approve|reject>/<key>`.
- `handleNtfyButton` checks the key against the stored hash, then records the decision with the same compare-and-swap
  `decide` as Slack and the web page, and updates the Slack card. It never runs the action; the waiting call (or the
  repeat call with `approval_id`) does, through `checkApproval`, once.
- A GET (a link preview) decides nothing. Keys only work while the request is pending (15 minutes).
- Requests with a must-tick box (`issue_temp_token`, `open_gateway`, `set_secret`) get no Approve button on the phone:
  open them to approve in Slack or on the web page. Reject is always one tap.
- The notification shows the same summary lines as the Slack card, never a request body or a secret. On the public
  ntfy.sh server those lines pass through ntfy's servers; use your own server for anything more private.
