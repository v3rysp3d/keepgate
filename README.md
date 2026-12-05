# keepgate

A security gateway for the [Model Context Protocol](https://modelcontextprotocol.io), written in Rust on the official SDK ([`rmcp`](https://github.com/modelcontextprotocol/rust-sdk)).

keepgate sits between an MCP client (Claude Code, Claude Desktop, Codex, Cursor) and an MCP server. Every tool call passes through a policy that can allow it, deny it, or (soon) stop and ask a human, and every decision is written to a hash-chained audit log.

```
client ──stdio──▶ keepgate run ──stdio──▶ server process
```

> **Status: pre-alpha.** This is the first vertical slice of v0.1: a transparent stdio proxy, a first cut of the policy engine and the audit log. It has not been reviewed by anyone outside the project. Do not rely on it to protect anything yet. The [roadmap](#roadmap) says what is missing.

## What it does not do

Read this before the feature list.

- **It is not a sandbox.** keepgate mediates MCP messages. A server process can still read files and open sockets on its own.
- **It does not see an agent's built-in tools.** A coding agent's own shell, file-edit and web-fetch tools do not travel over MCP and never reach keepgate. It mediates MCP servers only.
- **It is not egress control.** Pair it with a container, a network policy or an egress proxy for that.
- **In this version it does not scan content.** There is no prompt-injection scanning, no secret redaction, no tool pinning and no rate limiting yet. Tool results, resources and prompts are forwarded as the server sent them.
- **In this version it cannot ask a human.** A rule that decides `ask` is treated as a denial (configurable), because the approval flow is not built yet.

## What works today

| | |
|---|---|
| Transparent proxy | `keepgate run -- <server command>` starts the server and relays every message in both directions: requests, responses, notifications and the requests a server makes of its client. It works with both protocol eras (the `initialize` handshake up to `2025-11-25`, and stateless `2026-07-28`) because it relays the negotiation instead of taking part in it. |
| Policy | A TOML file of `allow` / `ask` / `deny` rules matched on server, tool name and argument values. Denied calls are answered by keepgate and never reach the server. Tools that are denied whatever their arguments are removed from `tools/list`. |
| Audit log | JSON Lines, one record per decision and per outcome, hash-chained. `keepgate audit verify` detects any edit, deletion from the middle, reordering or duplication. |
| Server environment | The server process gets an explicit list of environment variables (`PATH`, `HOME` and a few others by default) and nothing else from the client's environment. |
| CLI | `run`, `policy check`, `policy explain`, `audit verify`. |

**Transparency is tested, not asserted.** The official MCP conformance suite is run directly and through `keepgate run` on every pull request, for both protocol eras. Of the 96 scenarios in scope, 95 give identical results check by check; the one that differs is an unscored extension scenario where keepgate drops a request parameter the SDK's types do not model. [conformance/README.md](conformance/README.md) has the method, the tables and the limits. A second job plays scripted sessions to three published servers (the reference filesystem, everything and fetch servers) directly and through keepgate, and compares every message: of 69, all carry the same data, 61 with the protocol's own members in a different order and 8 with a whole number written back as a float (`1` as `1.0`). Tool schemas, arguments, structured content and `_meta` are forwarded byte for byte.

## Quickstart with Claude Code

Build and install the binary (keepgate is not on crates.io yet):

```bash
git clone https://github.com/v3rysp3d/keepgate && cd keepgate
cargo install --path crates/keepgate
```

Suppose your project's `.mcp.json` starts the filesystem server like this:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
```

Put keepgate in front of it by making keepgate the command and moving the original command after `--`:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "keepgate",
      "args": ["run", "--config", "keepgate.toml", "--server", "fs", "--",
               "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
```

Tool names and the client's per-server UI are unchanged, and removing keepgate is a one-line revert. `--server fs` is the name your policy rules will use for this server.

Then write `keepgate.toml` next to it:

```toml
version = 1

[defaults]
decision = "ask"               # what happens when no rule matches: allow | ask | deny
on_ask_unavailable = "deny"    # there is no approval flow yet, so `ask` becomes this

[audit]
path = "~/.local/state/keepgate/audit.jsonl"

[[rule]]
id = "fs-reads"
match = { server = "fs", tool = ["read_*", "list_*", "search_files", "get_file_info"] }
decision = "allow"

[[rule]]
id = "fs-never-dotfiles"
match = { server = "fs", tool = "*" }
args = [{ pointer = "/path", glob = ["**/.ssh/**", "**/.aws/**", "**/.env*", "**/.git/config"] }]
decision = "deny"
reason = "credential paths are never readable or writable through the gateway"
```

Check it before you use it:

```console
$ keepgate policy check --config keepgate.toml
keepgate.toml: ok
  rules:    2
  default:  ask (when no human can be asked: deny)
  policy:   sha256:…

$ keepgate policy explain --config keepgate.toml \
    --call '{"server":"fs","tool":"read_file","arguments":{"path":"/home/me/.ssh/id_ed25519"}}'
decision: deny
  matched  fs-reads           allow
  matched  fs-never-dotfiles  deny   <- wins (deny > allow)
reason: credential paths are never readable or writable through the gateway
```

When the model tries that call, it gets an ordinary tool result marked as an error, which it can read and relay:

> keepgate denied this call to fs.read_file (rule fs-never-dotfiles): credential paths are never readable or writable through the gateway. The call was not made.

The same result carries a machine-readable verdict in `_meta` under `io.github.v3rysp3d.keepgate/decision`.

To try keepgate without a real server, the repository includes a small demo server and a policy for it:

```bash
cargo build --example demo-server
keepgate run --config examples/keepgate.toml --server notes -- target/debug/examples/demo-server
```

With no `--config`, `keepgate run` forwards everything and says so on standard error.

### The server's environment

A server started by keepgate does not inherit keepgate's environment. It gets the variables on an allowlist and nothing else, so a token that happens to be in the client's environment is not handed to every server. By default the list is `HOME`, `LOGNAME`, `PATH`, `SHELL`, `TERM` and `USER` (on Windows: `APPDATA`, `HOMEDRIVE`, `HOMEPATH`, `LOCALAPPDATA`, `PATH`, `PROCESSOR_ARCHITECTURE`, `PROGRAMFILES`, `TEMP`, `TMP`, `USERNAME`, `USERPROFILE`, plus the five variables Windows programs cannot start without).

**This is the one place wrapping is not a drop-in change.** If your client config gives the server a variable through an `env` block, that variable now stops at keepgate until you name it:

```json
"command": "keepgate",
"args": ["run", "--inherit-env", "GITHUB_TOKEN", "--", "npx", "-y", "some-server"],
"env": { "GITHUB_TOKEN": "…" }
```

or, in the policy file, for the server `--server` names:

```toml
[[upstream]]
name = "github"
inherit_env = ["PATH", "HOME", "GITHUB_*"]   # the whole list; nothing else is inherited
```

`--inherit-env` adds to whichever list applies. A `*` in a name matches any run of characters. At start, keepgate prints the names (never the values) of the variables it withheld, so a server that fails for want of one is easy to diagnose.

This limits what a server is handed. It does not stop a server reading files, and it is not a sandbox.

## Policy

**Evaluation.** Every rule that fits a call contributes its decision, and the most severe wins: `deny` beats `ask` beats `allow`. If no rule fits, `defaults.decision` applies. There is no rule ordering to reason about. Two properties follow, and both are property-tested:

- the result does not depend on the order rules are written in, and
- once a rule has matched a call, adding rules can only keep the decision or make it more severe. No rule can weaken another rule's denial.

A rule fits a call when its `match` names the server and tool (glob patterns; either may be a list), every matcher in `args` holds, and no matcher in `unless` does.

**Argument matchers.** Each has a `pointer` (a JSON Pointer into the call's arguments; `""` is the whole object) and one operator:

| Operator | Matches when the value at the pointer… |
|---|---|
| `equals = v` | equals `v` (numbers compare by value) |
| `in = [v, …]` | equals one of the values |
| `glob = "p"` or `["p", …]` | is a string matching a glob. `*` stops at `/`, `**` does not |
| `regex = "re"` | is a string the regular expression finds a match in. Linear-time, so a policy cannot hang the gateway |
| `max_len = n` | is a string of at most `n` characters |
| `range = { min, max }` | is a number in the inclusive range |
| `path_within = ["/dir", …]` | is a string naming a path inside one of the directories |
| `url_scheme_in = ["https", …]` | is a string that is a URL with one of the schemes |
| `url_host_in = ["docs.rs", "*.github.com", …]` | is a string that is a URL whose host is listed (`*.x` matches subdomains, not `x`) |

A pointer that does not resolve never matches.

**Path and URL checks say "unclear".** They are lexical: they read the string and touch neither the filesystem nor the network. Paths are cleaned (`.`, `..`, empty parts, Unicode NFC) and compared with each root by component, so `/srv/app-secrets` is not inside `/srv/app`. When a value is one nobody can be sure about (a NUL byte, a relative path, `~`, `..` above the root, a UNC path or Windows device name, a URL with credentials or a backslash, a host written as `0x7f.1`), the answer is neither yes nor no. The rule's decision settles it in the safe direction: an unclear value never satisfies a rule that allows, and always satisfies a rule that asks or denies (and an unclear `unless` exception never lifts a restriction). They cannot see symbolic links, redirects, or where a hostname resolves to. See [SECURITY.md](SECURITY.md).

**Argument schemas.** `keepgate` remembers each tool's `inputSchema` from `tools/list` and checks the arguments of a call the policy allows against it. `[validate] json_schema = "enforce"` (the default) blocks a mismatch with an `isError` result and records it as denied by `json_schema`; `"warn"` logs it and forwards; `"off"` skips it. A tool the server never listed is not checked. Schemas over 256 KiB or 64 levels deep are not used, and `$ref` outside the schema is refused. The schema is the server's own description, so this catches malformed calls, not hostile servers.

**Testing a policy.** `keepgate policy test --config policy.toml [tests.test.toml …]` runs `[[case]]` tables (`call = {server, tool, arguments}`, `expect = {decision, rule?, hidden?}`); without files it reads `*.test.toml` in `tests/` beside the policy. Exit status 3 if a case fails. [examples/spec-6-1](examples/spec-6-1) is the specification's example policy with its tests.

**Strict by design.** An unknown key, an unknown operator, or a section of the planned format that this version does not enforce (`[scan]`, `[[limit]]`, `contains_secret`, `[[validate.url]]`, …) is an error, and `keepgate run` refuses to start the server. A gateway that silently ignored `[scan.secrets]` would be claiming protection it does not give.

**Limits to know about.** `glob`, `regex` and `equals` match the argument value as sent: `glob = "**/.ssh/**"` matches `/home/me/.ssh/id` but not `/home/me/x/../.ssh/id`. Use `path_within` where a path matters, and remember that none of this is a defence against a server that follows symbolic links or reads the same path spelled in a way keepgate does not know.

## Audit log

One JSON object per line. Arguments are recorded as a digest, never as content.

```json
{"action":"blocked","args_digest":"sha256:9f2c…","decision":"deny","hash":"8e60…","kind":"tool_call","policy":"sha256:77aa…","prev":"0000…","principal":"local:nathan/claude-code","rules":["fs-never-dotfiles"],"seq":0,"server":"fs","tool":"read_file","ts":"2027-02-03T02:14:07.193Z","v":1}
```

Each record's `hash` is SHA-256 over the previous record's hash followed by the canonical JSON of the record. `keepgate audit verify <file>` recomputes the chain and exits with status 4 if it does not hold.

**Tamper-evident, not tamper-proof.** Editing a record, deleting one from the start or middle, reordering, duplicating, or changing any single byte breaks the chain; the tests check each of these. Two things a bare hash chain cannot show:

- **Truncating the tail** leaves a shorter log that still verifies. `audit verify` prints the head hash; keep it somewhere the gateway's user cannot write, and compare.
- **Someone who can rewrite the whole file** can recompute every hash. Checkpoints (below) raise the bar to stealing a key, and the anchor above is still the real defence.

**Checkpoints.** Every 1000 records or 60 seconds (the time is only looked at when a record is appended), and when keepgate exits, a `checkpoint` record states how many records came before it and the hash of the last, and with `[audit] sign = true` carries an Ed25519 signature over both. The key is created on first use at `[audit] key` (default `audit.key` beside the log, mode 0600) and keepgate prints its public half at start. `keepgate audit verify FILE --public-key HEX` (or `--key-file`) then requires every checkpoint to be signed by that key, so someone who rewrites the log without the key cannot pass. The key lives on the same machine as the log: this defeats an attacker who can write the log but not read the key, and nobody else. Without `--public-key`, signatures are not checked and verify says so. Records after the last checkpoint are not vouched for by it.

If the audit log cannot be written, tool calls are refused: a call that cannot be recorded is not forwarded.

## Threat model, in brief

keepgate assumes the MCP server, the content it returns and the model's choice of tool calls may all be hostile, and that the human and the gateway's own files are not.

| Threat | Today | Planned |
|---|---|---|
| A steered model calls a destructive tool, or reads a credential path | Policy rules on tool and arguments; denied tools hidden | Path and URL validators, human approval |
| A server slips tools past the filter with a malformed or unsolicited `tools/list` result | A listing that cannot be parsed as one is replaced with an error; responses that answer no pending request are dropped | |
| No record of what was called and decided | Hash-chained audit log | Signed checkpoints |
| Hidden instructions in tool descriptions (tool poisoning) | Not addressed | Scan definitions on `tools/list` |
| A server changes a tool after approval (rug pull) | Not addressed | Pin tool definitions by hash |
| Injection through tool results | Not addressed | Normalise and scan results; wrap untrusted content |
| Secrets leaving in arguments or arriving in results | Not addressed | Secret detection and redaction |
| Runaway loops and cost | Not addressed | Rate, concurrency and size limits |
| A malicious server binary | Out of scope | Use a sandbox |

Detection of injected text is heuristic and will miss things. When the scanners land, each release will publish measured detection and false-positive rates on an open corpus, including the cases that are missed.

## Design notes

- **A typed relay.** In wrap mode keepgate does not terminate the protocol. It relays messages between two `rmcp` transports, parsing each one into the SDK's model types and serialising it again. What is forwarded is exactly what was inspected, so the gateway and the client cannot disagree about what a message says. The cost is that keepgate is not byte-for-byte transparent: fields the SDK's types do not model are dropped, the protocol's own members are written in the SDK's order, and a few numbers are re-spelled. The wire tests, the conformance run and the real-server fidelity tests pin exactly what that means, and [UPSTREAM.md](UPSTREAM.md) records it.
- **One loop sees everything.** There is no path for a message around the relay, and it applies backpressure instead of buffering, so a peer that stops reading cannot make it grow.
- **Fail closed.** An invalid policy, an unwritable audit log or an unparseable tool list all stop the thing they would have let through.
- **Pure core.** Policy and audit take and return plain data and know nothing about the SDK, which keeps them property-testable and limits an SDK upgrade to one crate.
- **`unsafe` is forbidden** in every crate.

```
crates/
  keepgate/          the binary: CLI, config loading, wiring
  keepgate-core/     decisions, canonical JSON, digests; no I/O
  keepgate-policy/   policy parsing, compilation, evaluation; pure
  keepgate-audit/    hash chain, log file, verification
  keepgate-proxy/    all rmcp use: the relay, mediation, stdio wrapping
```

## Roadmap

In order. Each item lands with its tests.

1. **Finish the foundations.** Done: the official MCP conformance suite through the proxy, fidelity tests against real servers, an explicit environment allowlist for the server process. Still to do: try the approval mechanisms in each client, and the first contribution upstream.
2. **Policy and audit, complete.** Path and URL validators, JSON Schema validation of arguments, `policy test` files, signed audit checkpoints.
3. **Detection and measurement.** Text normaliser, secret detectors in both directions, injection rules, tool pinning. An evaluation harness and a scorecard in CI that reports recall, false positives and asks per 100 benign calls.
4. **Human approval.** `ask` through the protocol's own elicitation (an `input_required` round on `2026-07-28`), with a local fallback. Rate and size limits.
5. **Gateway mode.** Several upstream servers behind one endpoint, Streamable HTTP, cross-server checks.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Failure (the server could not be started, a file could not be read) |
| 2 | Usage error |
| 3 | The policy is invalid |
| 4 | Audit verification failed |

In `run` mode standard output carries protocol messages and nothing else. Diagnostics go to standard error; set `KEEPGATE_LOG=debug` for more.

## Development

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

Minimum supported Rust version: 1.89.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
