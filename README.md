# Landfall Bitbucket Bridge

Forge app that connects a Bitbucket Cloud workspace to **Landfall** (the Jira/Confluence app). Landfall cannot mix Bitbucket workspace scopes with site scopes, so it sends signed requests to this app's webtrigger bridge instead.

## Configure

1. Deploy and install the app on your Bitbucket workspace.
2. In Bitbucket, open **Workspace settings → Landfall Bridge**.
3. Copy the **Web Trigger URL**.
4. Click **Generate secret** and copy the secret while it is shown (it is displayed only once).
5. In Jira, open **Settings → Apps → Landfall Settings**, paste the URL and secret, and save.

The secret can also be supplied through the `LANDFALL_BRIDGE_SECRET` environment variable for CLI-configured installs. A secret managed on the settings page takes precedence.

Rotate or remove the secret at any time from the same Bitbucket settings page. After rotating, update the secret in Landfall as well.

## Bridge actions

| Action | Kind | Purpose |
| --- | --- | --- |
| `get-context` | read | Repository summary: default branch, branches, open pull requests |
| `create-branch` | write | Create a branch |
| `delete-branch` | write | Delete a branch |
| `create-pr-draft` | write | Commit a handoff file and open a draft pull request |
| `decline-pr` | write | Decline a pull request |

Every request must be signed with HMAC-SHA256 over the raw body and sent in the `x-landfall-signature` header.

## Required scopes

Declared in `manifest.yml`:

- `read:repository:bitbucket`
- `read:pullrequest:bitbucket`
- `write:repository:bitbucket`
- `write:pullrequest:bitbucket`
- `storage:app`

## Development

```sh
npm test        # unit tests
forge lint      # validate the app and manifest
forge deploy    # deploy (do not deploy from tests)
forge install   # install on a Bitbucket site
```
