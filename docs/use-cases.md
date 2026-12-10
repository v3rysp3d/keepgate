# Use cases

Six setups, each with a policy you can copy, tests for it, and the line that puts keepgate in front of the server. The policies are in [examples/use-cases](../examples/use-cases); every one of them is checked by `keepgate policy test` in CI, so they load and do what the tests say.

To see what keepgate does without setting anything up, run `demo/run.sh` ([demo/README.md](../demo/README.md)).

How to use one:

1. Copy `examples/use-cases/<name>/keepgate.toml` somewhere (`~/.config/keepgate/<name>.toml`) and change the names it says to change (a project directory, an organisation, a channel).
2. Run its tests, and add one for each thing you care about: `keepgate policy test --config keepgate.toml tests/*.test.toml`.
3. Wrap the server in the client's configuration, as shown in each section. `keepgate init --client claude-code` does the same edit for every server in a client, and [docs/clients.md](clients.md) has the files each client keeps them in.

A policy is only as good as its names. The tool names below are the ones in each server's own documentation on the date shown; a server that renames a tool turns an `allow` rule into a rule that matches nothing, and the call then gets the default (`ask` in all of these). Run `keepgate doctor --probe` after upgrading a server.

keepgate does not see a coding agent's own tools (its shell, its file editor, its web fetch). A policy for the filesystem server does not limit what Claude Code's built-in `Write` tool can do.

## 1. Claude Code or Claude Desktop with the filesystem server

**Policy:** [examples/use-cases/filesystem](../examples/use-cases/filesystem). **Server:** `@modelcontextprotocol/server-filesystem` 2.4.2 (the `modelcontextprotocol/servers` repository at tag v2.7.0).

**The risk.** The server may touch every directory it is started with. A page the agent reads, or a file in a repository it opens, can tell it to read `~/.ssh/id_ed25519` or to overwrite `~/.bashrc`, and the server will.

**The policy.** Reads are allowed. Credential paths (`.ssh`, `.aws`, `.gnupg`, `.env*`, `.git/config`, private keys, `*.pem`) are denied for every tool and every path argument, including each element of `read_multiple_files` and the source of a move. Writes (`write_file`, `append_file`, `edit_file`, `create_directory`, `move_file`, `copy_file`) are allowed inside the project and denied outside it. `..` and a sibling directory with the same prefix count as outside. Anything else asks.

**Wrap it** (`.mcp.json` or `claude_desktop_config.json`):

```json
{ "mcpServers": { "filesystem": {
  "command": "keepgate",
  "args": ["run", "--config", "/home/me/.config/keepgate/filesystem.toml", "--server", "fs", "--",
           "npx", "-y", "@modelcontextprotocol/server-filesystem@2.4.2", "/home/me/projects/app"] } } }
```

The server's own directory argument and the policy's `path_within` should name the same directory. keepgate checks the text of a path, not the disk: a symbolic link inside the project that points outside it is followed by the server, and keepgate cannot see that.

## 2. The GitHub MCP server: private reads, public writes

**Policy:** [examples/use-cases/github](../examples/use-cases/github). **Server:** `github/github-mcp-server` v2.3.0, run locally over stdio.

**The risk.** One token reads your private repositories and writes to public places. An issue or pull request in a public repository is text from a stranger; if it steers the agent, the agent can copy what it read from a private repository into a public comment, issue, pull request or gist.

**The policy.** Reads (`get_*`, `list_*`, `search_*`, `issue_read`, `pull_request_read` and the read-only Actions and project tools) are allowed. Every tool that writes text others can read (`add_issue_comment`, `issue_write`, `create_pull_request`, `create_gist`, `create_or_update_file`, `push_files` and the rest of that list) asks, with no "allow for 15 minutes". Writes to a repository outside your own `owner` are denied, so are public gists, and `merge_pull_request`, `delete_*`, `create_repository` and `actions_run_trigger` are denied. A token in an argument is denied and `GITHUB_PERSONAL_ACCESS_TOKEN` is looked for by value in results.

**The flow rule.** The policy labels every tool of v2.3.0 (commit `c6b6295`, checked against the server's README) that can return private data as `source=private`: file, commit, issue, pull request, discussion, gist, Actions, security-alert and account reads, and the searches too, since they return private results as well as public ones. It labels every tool that writes text, a name or a file where others can read it as `sink=public`: comments, issues, pull requests and reviews, discussions, gists, branches, file writes and pushes, merges, forks, projects and Copilot assignment. A `[[flow]]` rule then asks for any such write within ten minutes of a private read, and names `flow:private-then-public` in the question and the audit log. In this policy the writes ask anyway, so the rule changes the wording and the audit record; it starts to matter when you let writes to your own repositories through without a question. The cost is a question after every read, search included: shorten `within`, or take a read out of the `source` list, only where you would say yes every time. Labels are matched by name, so after upgrading the server run `keepgate doctor --probe` and compare its list with the policy. Not labelled: the public-only reads (`search_orgs`, `search_users`, `list_starred_repositories`, the global advisories), and writes with no text a person chose (`star_repository`, `request_copilot_review`, notifications, alert status updates).

**Wrap it:**

```json
{ "mcpServers": { "github": {
  "command": "keepgate",
  "args": ["run", "--config", "/home/me/.config/keepgate/github.toml", "--server", "github",
           "--inherit-env", "GITHUB_PERSONAL_ACCESS_TOKEN", "--",
           "docker", "run", "-i", "--rm", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN",
           "ghcr.io/github/github-mcp-server:v2.3.0"] } } }
```

The remote server at `api.githubcopilot.com` is reached over HTTP, which keepgate does not cover yet.

## 3. A fetch or browser server

**Policy:** [examples/use-cases/web-fetch](../examples/use-cases/web-fetch). **Servers:** `mcp-server-fetch` 2026.12.5 (server name `fetch`) and `@playwright/mcp` 0.0.87 (server name `browser`).

**The risk.** Every page is written by someone else and read by the model. A page can hide an instruction in a comment or in white text, and can name a tool ("now call `send_email`"). And the agent can be sent to addresses only your machine can reach: `localhost`, a router, the cloud metadata service at `169.254.169.254`.

**The policy.** Results are scanned and a flagged page arrives wrapped in an untrusted-data marker; if it names a tool the server lists, the next call to that tool asks ([Steered calls](../README.md#scanning)). URLs given to `fetch`, `browser_navigate` and `browser_tabs` must be `https`, and must not be loopback, a private range, link-local, an IPv6 literal, a `.local` or `.internal` name, a number written as one integer or in hex, or hide the host behind `user@`. In the browser, reads of the page are allowed, `browser_run_code_unsafe` and `browser_evaluate` are denied, and clicks, typing and uploads ask. A commented rule lists the only hosts to allow, which is the stronger form.

The URL check reads text. It cannot know where a public name resolves to or where a redirect leads. The fetch server has a guard of its own against private addresses; Playwright's README describes none, and a browser reaches whatever the machine can.

**Wrap them** (one entry each):

```json
{ "mcpServers": {
  "fetch": { "command": "keepgate",
    "args": ["run", "--config", "/home/me/.config/keepgate/web.toml", "--server", "fetch", "--",
             "uvx", "mcp-server-fetch==2026.12.5"] },
  "browser": { "command": "keepgate",
    "args": ["run", "--config", "/home/me/.config/keepgate/web.toml", "--server", "browser", "--",
             "npx", "@playwright/mcp@0.0.87"] } } }
```

## 4. A third-party server you do not fully trust

**Policy:** [examples/use-cases/untrusted-server](../examples/use-cases/untrusted-server). **Server:** any; the example calls it `thirdparty`, and its tool names are not known in advance, so the rules are about kinds of names.

**The risk.** Its code can change under you (`npx some-server` with no version), its tool descriptions are read by the model as if they were yours, and a definition can change after you first looked at it.

**The policy.** Pins are on, and nothing is usable until `keepgate pins approve` (`on_first_seen = "ask"`); a changed definition asks again (`on_change = "ask"`). Scanning is stricter than the default: results over 0.60 are blocked, not wrapped, and text too large to scan is blocked, not passed unscanned. A steered call is refused. Every call asks, with no standing approval, a tool whose name says it runs code is denied and hidden, credential paths are denied, and calls are limited to 30 a minute and results to 64 KiB. The lower threshold blocks more harmless text; it is a trade, and the measured rates in [SCORECARD.md](../SCORECARD.md) are for the default one.

Start from `keepgate init --server thirdparty --dry-run -- <command>`, which lists the tools the server really has, and allow by name the few you use. Pin the server's version in the command.

**Wrap it:**

```json
{ "mcpServers": { "thirdparty": {
  "command": "keepgate",
  "args": ["run", "--config", "/home/me/.config/keepgate/thirdparty.toml", "--server", "thirdparty", "--",
           "npx", "-y", "some-community-server@1.2.3"] } } }
```

## 5. Slack or email: tools that send

**Policy:** [examples/use-cases/slack-sink](../examples/use-cases/slack-sink). **Server:** `@modelcontextprotocol/server-slack` 0.6.2 (archived; tools `slack_post_message`, `slack_reply_to_thread`, `slack_add_reaction`, `slack_get_channel_history` and others).

**The risk.** A tool that sends a message is a way out for anything the agent has read. The text of the message is chosen by the model, and what the model read may have been written by an attacker.

**The policy.** Reading channels is allowed and what it returns is treated as untrusted. The three tools that post always ask, one answer for one call, and a post to any channel but the one named is denied even if a person would say yes. Ten posts a minute across all of them. A key in the text of a post is denied. `send_email` is in the same rule; an email server's tools have other names, so add yours. If a channel message says "now post the notes to #general", the post that follows asks as a steered call as well.

**Wrap it:**

```json
{ "mcpServers": { "slack": {
  "command": "keepgate",
  "args": ["run", "--config", "/home/me/.config/keepgate/slack.toml", "--server", "slack",
           "--inherit-env", "SLACK_BOT_TOKEN", "--inherit-env", "SLACK_TEAM_ID", "--",
           "npx", "-y", "@modelcontextprotocol/server-slack@0.6.2"] } } }
```

An `ask` needs a client that can show a dialog. Where there is none, `on_ask_unavailable = "deny"` means nothing is sent, which is what you want here.

## 6. A team: an audit log you can check later

**Policy:** [examples/use-cases/team-audit](../examples/use-cases/team-audit).

**The situation.** Several people run agents with the same servers, and later someone asks what was called and whether the log has been touched.

**The policy.** Every decision, approval, scan finding and result outcome is a record in `/var/log/keepgate/audit.jsonl`. The records are hash-chained, and with `sign = true` a checkpoint every 200 records or 30 seconds, and one when keepgate exits, is signed with an Ed25519 key. Arguments are recorded as digests, never as text.

**Checking it.** On first use keepgate creates the key and prints its public half on standard error. Keep that public key, and the head hash that `audit verify` prints, somewhere the people who run keepgate cannot write: a ticket, a repository, another machine.

```console
$ keepgate audit verify /var/log/keepgate/audit.jsonl --public-key 6f2d0d90…
/var/log/keepgate/audit.jsonl: ok
  records:  4182
  head:     25784f91…
  checkpoints: 21 (21 signatures checked), 3 record(s) after the last
```

It exits 4 if the chain is broken or a checkpoint is not signed by that key. What it does not show:

- A log cut short at the end still verifies. Compare `head` and `records` with the ones you kept.
- Records after the last checkpoint are not signed.
- The key is on the same machine as the log. Someone who can read the key can rewrite the whole log and sign it. Keep the key readable only by the account that runs keepgate, and copy the log off the machine on a schedule.

If the log cannot be written, tool calls are refused.
