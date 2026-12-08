# Clients

How to put keepgate in front of the MCP servers a client already has, and what has been tried in which client.

`keepgate init --client <name>` reads the client's configuration, lists its servers and shows the change it would make to each stdio server's entry. Nothing is written without `--write`. `keepgate doctor --client <name>` says which servers are routed through keepgate. `keepgate init --client <name> --undo --write` puts the original entries back.

## What has been tested

"Tested" means a real session in that client, with keepgate between it and a server, on the date given. Everything else is marked as not tested, including where the configuration format is read and rewritten correctly as far as the client's documentation and the tests on fixture files can say.

| Client | Version | Date | Wrapping (`init --client`) | Allow / deny | `ask` through the client's dialog | `ask` through `keepgate approvals` | Audit log |
|---|---|---|---|---|---|---|---|
| Claude Code, interactive | 2.1.339 (Linux) | 2026-12-08 | works (`--mcp-config` file) | works | **works**: the dialog is shown, "allow once" forwards the call | not tried (the dialog answered) | verifies |
| Claude Code, `claude -p` | 2.1.339 (Linux) | 2026-12-08 | works (`--mcp-config` file) | works | **no dialog**: the request is cancelled at once and the call is refused | **works** with `channels = ["local"]` | verifies |
| Claude Desktop | | | format read and rewritten on fixtures; **not yet tested** in the app | not yet tested | not yet tested | not yet tested | |
| Cursor | | | format read and rewritten on fixtures; **not yet tested** in the app | not yet tested | not yet tested | not yet tested | |
| VS Code | | | format read and rewritten on fixtures; **not yet tested** in the app | not yet tested | not yet tested | not yet tested | |
| Claude Agent SDK | | | no configuration file to read (servers are passed in code) | not yet tested | not yet tested | not yet tested | |
| Codex | | | not supported by `init --client` (its configuration is TOML) | not yet tested | not yet tested | not yet tested | |

### The Claude Code test, check by check

Claude Code 2.1.339 on Linux, model Haiku, the repository's demo notes server (`crates/keepgate/examples/demo-server.rs`) wrapped by `keepgate init --client-config mcp.json --write`, started with `claude --mcp-config mcp.json --strict-mcp-config` and `--allowedTools` for the three notes tools. The policy had one rule of each kind: `allow` for `list_notes` and `read_note`, `deny` for any `path` matching `**/.env*`, `ask` for `write_note`; the default was `deny`. Three `claude -p` runs and one interactive session.

Claude Code spoke protocol revision `2026-07-28` to keepgate (a `server/discover` request, then requests that each carry the version and the client's capabilities), and declared `elicitation: {form, url}` in both modes.

| Check | What happened |
|---|---|
| (a) An allowed call works | `list_notes` returned `notes/.env` and `notes/todo.md`; `read_note` of `notes/todo.md` returned `- ship keepgate`. Audit: `tool_call` `forwarded` under `notes-reads`, then `tool_result`. |
| (b) A denied call is refused with keepgate's message | `read_note` of `notes/.env` came back as an error result with the text `keepgate denied this call to notes.read_note (rule notes-never-dotfiles): credential paths are never readable or writable through the gateway. The call was not made.` The model repeated it word for word. Audit: `tool_call` `blocked`. `delete_all_notes`, denied whatever its arguments by the default, was not in the tool list Claude Code saw. |
| (c) `ask`, in `claude -p` | No dialog, and no waiting. keepgate answered the call with `input_required` carrying an `elicitation/create`; Claude Code retried within 2 ms with `inputResponses: {"keepgate.approval": {"action": "cancel"}}`. keepgate refused the call: `keepgate did not forward this call to notes.write_note (rule notes-writes-ask): it needs human approval, and the approval request was dismissed without an answer. The call was not made.` Audit: `tool_call` `asked`, `approval` on channel `elicitation` with outcome `cancelled`, `tool_call` `blocked`. |
| (c) `ask`, in `claude -p`, with `channels = ["local"]` | Works. The call was held; in a second shell `keepgate approvals --state-dir … list` showed it (server, tool, rule, each argument, seconds left) and `keepgate approvals --state-dir … allow <id>` released it. The call returned `wrote 5 bytes to notes/new.md` and the next `read_note` returned `hello`. Audit: `approval` on channel `local`, outcome `allow_once`, 3201 ms. Both subcommands are non-interactive, so a script can answer. |
| (c) `ask`, interactive | Works. Claude Code showed "MCP server "notes" requests your input" with keepgate's message and a `Decision` field offering `allow once`, `allow for 15 minutes` and `deny`. Choosing `allow once` and Accept sent `{"action": "accept", "content": {"decision": "allow once"}}` and the call went through. |
| (d) The audit log has the records and verifies | 29 records over the four sessions; `keepgate audit verify` printed `ok`, exit 0. |

Three things worth knowing from it:

- **In `claude -p`, list only `local`.** Claude Code declares elicitation in headless mode and then cancels every request, and a cancelled request is an answer: keepgate does not go on to the next channel. With `channels = ["elicitation", "local"]` a headless run therefore never reaches `keepgate approvals`. A run that should be answerable from another terminal needs `channels = ["local"]`.
- **The dialog shows the first four lines of the message.** In the interactive dialog the message was cut after `path:` with "… (+2 more lines)", so the `content` argument and the call id were not on screen until expanded. The tool and the rule are always in the lines shown; arguments after the first may not be.
- **An `Elicitation` hook can answer for the person.** Claude Code can be configured to answer elicitation requests without showing them ([hooks](https://code.claude.com/docs/en/hooks#elicitation)). keepgate cannot tell. For calls that matter, use `local`.

Not tried in Claude Code: the handshake-era (`2025-11-25` and older) elicitation path, since this version did not use it; "allow for 15 minutes"; Windows and macOS.

## Setting up each client

In every case:

1. Install keepgate where the client can find it. A client started from a desktop launcher does not have your shell's `PATH`; give `--keepgate-command /full/path/to/keepgate` then.
2. Quit the client (some rewrite their configuration while running), and run `keepgate init --client <name>` to see what would change.
3. Run it again with `--write`. keepgate starts each stdio server once to ask for its tools, writes a starter policy for it in `~/.config/keepgate/policies/<server>.toml`, pins the tool definitions, backs the configuration file up beside it (`<file>.keepgate-backup-<time>`) and rewrites the entries.
4. Read the policies. They are made from what each server says about itself.
5. Start the client and run `keepgate doctor --client <name>`.

What the rewrite does to an entry:

```json
"github": {
  "command": "npx",
  "args": ["-y", "@modelcontextprotocol/server-github"],
  "env": { "GITHUB_TOKEN": "…" }
}
```

becomes

```json
"github": {
  "command": "keepgate",
  "args": ["run", "--config", "/home/me/.config/keepgate/policies/github.toml",
           "--server", "github", "--inherit-env", "GITHUB_TOKEN", "--",
           "npx", "-y", "@modelcontextprotocol/server-github"],
  "env": { "GITHUB_TOKEN": "…" }
}
```

- Only the `command` and `args` values are replaced in the file's text. Every other member of the entry, every other entry and the rest of the file stay byte for byte as they were.
- Each name in the entry's `env` is passed on with `--inherit-env`, because a server behind keepgate otherwise gets only `PATH`, `HOME` and a few others ([the server's environment](../README.md#the-servers-environment)). A variable the server reads from your shell and the entry does not name will be withheld; keepgate prints the withheld names when it starts, and `--inherit-env NAME` on the `init` command line adds one for every server.
- Values of `env` and `headers` are never printed. Command lines are printed with the values of options named like secrets, the user and query parts of URLs, and anything the secret detectors recognise, removed.
- A server that is already behind keepgate is left alone, so running `--write` twice is the same as running it once.
- HTTP, SSE and WebSocket servers are reported as **not covered**. keepgate cannot stand in front of them until gateway mode, and their calls do not pass through it.
- A server that cannot be started to list its tools is not wrapped, and the command exits 1. `--no-probe` wraps it anyway, with a policy that asks about every tool.
- `--undo` reads the original command back out of the `keepgate run` arguments (what follows `--`), so it needs neither the backup nor the state directory. Where the original was written by a JSON serialiser, wrap followed by undo gives the same bytes. Policies and pins are left in place.
- A policy file that already exists is kept, not rewritten. A server name is one policy and one set of pins: two entries with the same name share them when they start the same command, and get `name-2`, `name-3` when they do not. Across separate runs keepgate cannot tell, so give `--policy-dir` if two projects use one name for different servers.
- A file with comments in it is not JSON and is refused, unchanged.
- The backup of a project file is written in the project. Keep it out of version control if the file holds anything you would not commit.

### Claude Code

Configuration ([documentation](https://code.claude.com/docs/en/mcp)):

| Scope | File | Where in it |
|---|---|---|
| Project | `.mcp.json` in the project root | `mcpServers` |
| User | `~/.claude.json` | `mcpServers` |
| Local (one project, private to you) | `~/.claude.json` | `projects.<project path>.mcpServers` |
| Managed | `/Library/Application Support/ClaudeCode/managed-mcp.json` (macOS), `/etc/claude-code/managed-mcp.json` (Linux, WSL), `C:\Program Files\ClaudeCode\managed-mcp.json` (Windows) ([documentation](https://code.claude.com/docs/en/managed-mcp)) | `mcpServers` |

An entry with no `type` is a stdio server; `type` is otherwise `http`, `sse` or `ws`.

```bash
cd my-project
keepgate init --client claude-code            # what would change
keepgate init --client claude-code --write
keepgate doctor --client claude-code
```

This covers the project's `.mcp.json` in the current directory and everything in `~/.claude.json`: the user scope and the local scope of every project. `--only NAME` limits it to the servers with that name. The managed file is read and reported and never written. Servers that plugins bring, claude.ai connectors and servers passed with `--mcp-config` are not looked for; for an `--mcp-config` file use `--client-config FILE`.

For approvals, see the test above: the dialog works in an interactive session; for `claude -p` set `channels = ["local"]` in `[approvals]` and answer with `keepgate approvals`.

### Claude Desktop

Not yet tested in the app.

Configuration ([documentation](https://modelcontextprotocol.io/docs/develop/connect-local-servers)): `claude_desktop_config.json`, servers under `mcpServers`, in

- macOS: `~/Library/Application Support/Claude/`
- Windows: `%APPDATA%\Claude\`
- Linux: `~/.config/Claude/`

```bash
keepgate init --client claude-desktop --keepgate-command "$(command -v keepgate)"
keepgate init --client claude-desktop --keepgate-command "$(command -v keepgate)" --write
keepgate doctor --client claude-desktop
```

Give the full path: the app does not start servers with your shell's `PATH`. Quit the app first and start it again afterwards; it reads the file at start. Connectors added in the app's settings are not in this file and are not covered.

### Cursor

Not yet tested in the app.

Configuration ([documentation](https://cursor.com/docs/context/mcp); when it was read for this page that address redirected to `docs.grok.com/build/agents-window/mcp`, which gives these paths): `.cursor/mcp.json` in the project and `~/.cursor/mcp.json`, servers under `mcpServers`. Stdio entries have `command`, `args`, `env` and `envFile`; remote ones `url` and `headers`.

```bash
keepgate init --client cursor
keepgate init --client cursor --write
keepgate doctor --client cursor
```

Variables an `envFile` sets are not named in the entry, so keepgate cannot pass them on by itself: add `--inherit-env NAME` for each. An entry whose command uses `${workspaceFolder}` or another reference only Cursor can fill in cannot be started by `init`; wrap it with `--no-probe`.

### VS Code

Not yet tested in the app.

Configuration ([documentation](https://code.visualstudio.com/docs/copilot/reference/mcp-configuration)): `.vscode/mcp.json` in the workspace, servers under `servers`, each with a `type` of `stdio`, `http` or `sse`.

```bash
keepgate init --client vscode
keepgate init --client vscode --write
keepgate doctor --client vscode
```

The documentation gives no path for the user profile's `mcp.json`; pass it with `--client-config FILE`. The same page says this `servers` format is on its way out in favour of `mcpServers` in a workspace `.mcp.json` or `~/.copilot/mcp-config.json`; those are in the format `--client-config FILE` reads. An entry that takes a value from `${input:…}` cannot be started by `init`; wrap it with `--no-probe`. A file with comments is refused.

### Claude Agent SDK and anything else

Not yet tested.

The SDK takes its servers in code, so there is no file to rewrite. Make the change by hand: `keepgate` as the command, and `run --config <policy> --server <name> -- <original command and arguments>` as the arguments, as [the README's quickstart](../README.md#quickstart-with-claude-code) shows. `keepgate init --server <name> -- <command>` writes the policy.

Any other client that keeps its servers in a JSON file under `mcpServers` or `servers` can be handled with `--client-config FILE` in place of `--client NAME`.

## What `doctor --client` checks

For every server in the client's files:

- a stdio server that does not run through keepgate is a failure;
- a remote server is a warning, "not covered";
- for a server that runs through keepgate: that the `keepgate` command the entry names exists, that `keepgate run` would accept its arguments, that the policy file exists and compiles and has rules for the server name, that the server's own command can be found, whether a runner such as `npx` names an exact version, and whether any variable in the entry's `env` would be withheld from the server.

It exits 0 when nothing failed, 1 when a stdio server is not routed or could not start, and 3 when a policy is missing or invalid, as in [the README's table](../README.md#exit-codes). It starts nothing and changes nothing.
