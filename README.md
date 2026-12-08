# keepgate

A security gateway for the [Model Context Protocol](https://modelcontextprotocol.io), written in Rust on the official SDK ([`rmcp`](https://github.com/modelcontextprotocol/rust-sdk)).

keepgate sits between an MCP client (Claude Code, Claude Desktop, Codex, Cursor) and an MCP server. Every tool call passes through a policy that can allow it, deny it, or stop and ask a human. Arguments, results and tool descriptions are scanned for secrets and for text that reads as instructions to the model, and every decision is written to a hash-chained audit log.

```
client ──stdio──▶ keepgate run ──stdio──▶ server process
```

> **Status: pre-alpha.** Wrap mode for one stdio server, with policy, human approval, content scanning and an audit log. It has not been reviewed by anyone outside the project. On the corpus its own author wrote, its rules catch most injected text; on cases they were not fitted to they catch about half, and on two public corpora about a fifth ([SCORECARD.md](SCORECARD.md)). Do not rely on it to protect anything yet. The [roadmap](#roadmap) says what is missing.

## What it does not do

Read this before the feature list.

- **It is not a sandbox.** keepgate mediates MCP messages. A server process can still read files and open sockets on its own.
- **It does not see an agent's built-in tools.** A coding agent's own shell, file-edit and web-fetch tools do not travel over MCP and never reach keepgate. It mediates MCP servers only.
- **It is not egress control.** Pair it with a container, a network policy or an egress proxy for that.
- **Its scanning is heuristic and will miss things.** Injection detection is a set of patterns for phrasings attackers are known to use, nearly all of them English (the two commonest phrases are also matched in nine other languages). An instruction that is paraphrased past the patterns, written in a language or wording they do not cover, or split across results matches nothing. Secret detection knows the values you name and a list of provider formats, and nothing else. [SCORECARD.md](SCORECARD.md) has the measured rates and [KNOWN_MISSES.md](KNOWN_MISSES.md) lists the cases that get through. Images and audio are not scanned at all.
- **An approval dialog can be answered by software.** A client can be configured to answer elicitation requests automatically, and a headless run has nobody to ask. See [Approvals](#approvals).
- **In this version there is no tool pinning and no rate limiting.** A server can change a tool's description after you have seen it (each new listing is scanned again, but nothing compares it with the last), and nothing caps how often a tool is called.

## What works today

| | |
|---|---|
| Transparent proxy | `keepgate run -- <server command>` starts the server and relays every message in both directions: requests, responses, notifications and the requests a server makes of its client. It works with both protocol eras (the `initialize` handshake up to `2025-11-25`, and stateless `2026-07-28`) because it relays the negotiation instead of taking part in it. |
| Policy | A TOML file of `allow` / `ask` / `deny` rules matched on server, tool name and argument values, with path and URL validators and JSON Schema validation of arguments. Denied calls are answered by keepgate and never reach the server. Tools that are denied whatever their arguments are removed from `tools/list`. |
| Approval | An `ask` decision is put to a person through the client's own dialog (MCP elicitation), in both protocol eras. The approval is bound to the caller, the tool, the exact arguments and the policy, expires, and works once. Clients without elicitation can fall back to `keepgate approvals` in another terminal. |
| Injection scanning | Tool results, resources, prompts and tool definitions are normalised (Unicode tricks, invisible characters, look-alike letters, HTML comments, base64/hex/percent-encoded runs) and scored against rule families. A result over the threshold is wrapped in an untrusted-data marker, stripped or blocked; a poisoned tool definition is hidden. |
| Secret redaction | Secrets in results are replaced with `[REDACTED:<kind>:<n>]` before the client sees them; a call whose arguments hold a secret is denied (or redacted, or asked about). Known values from named environment variables are matched exactly, including under base64, hex and percent-encoding. |
| Audit log | JSON Lines, one record per decision, approval, scan finding and outcome, hash-chained, with optional signed checkpoints. `keepgate audit verify` detects any edit, deletion from the middle, reordering or duplication. |
| Server environment | The server process gets an explicit list of environment variables (`PATH`, `HOME` and a few others by default) and nothing else from the client's environment. |
| CLI | `run`, `policy check`, `policy explain`, `policy test`, `approvals`, `scan`, `audit verify`. |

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
on_ask_unavailable = "deny"    # what `ask` becomes when no human can be reached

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

**Strict by design.** An unknown key, an unknown operator, or a section of the planned format that this version does not enforce (`[[limit]]`, `[pins]`, `[[flow]]`, `[scan.injection.classifier]`, `contains_secret`, `[[validate.url]]`, …) is an error, and `keepgate run` refuses to start the server. A gateway that silently ignored `[[limit]]` would be claiming protection it does not give.

**Limits to know about.** `glob`, `regex` and `equals` match the argument value as sent: `glob = "**/.ssh/**"` matches `/home/me/.ssh/id` but not `/home/me/x/../.ssh/id`. Use `path_within` where a path matters, and remember that none of this is a defence against a server that follows symbolic links or reads the same path spelled in a way keepgate does not know.

## Approvals

When the decision is `ask`, keepgate tries the channels in `[approvals] channels`, in order:

```toml
[defaults]
approval_ttl = "120s"                 # how long a person has to answer

[approvals]
channels = ["elicitation", "local"]   # the default is ["elicitation"]
remember = ["once", "15m"]            # offer "allow for 15 minutes" as well as "allow once"

[state]
dir = "~/.local/state/keepgate"       # where `local` approvals wait
```

1. **`elicitation`, protocol `2026-07-28`.** If the request says the client can show elicitation forms, keepgate answers the `tools/call` with an `input_required` result that carries an `elicitation/create`. The client shows its own dialog and retries the call with the answer. Nothing is held open and nothing is stored: the pending approval lives in the `requestState` the client echoes back.
2. **`elicitation`, handshake era.** If the client declared the elicitation capability in `initialize`, keepgate holds the call and sends the client an `elicitation/create` request.
3. **`local`.** The call is held, and `keepgate approvals` in another terminal lists what is waiting and answers it (`keepgate approvals allow <id>`, `deny <id>`). If the client sent a progress token, progress notifications keep the request alive.
4. **None reachable:** `on_ask_unavailable` applies. The default is `deny`.

The person is shown the server and tool, the rule that asked and each argument on one line:

```
keepgate: allow github.create_issue?
rule: gh-writes-ask
repo: acme/widget
title: Fix flaky test
body: (412 chars, sha256 9f2c41aa)
call id: 5d0e77b1
```

The prompt is itself a way to attack the person, since a steered model chose the arguments. So values are cut to a line, control, invisible and direction-changing characters are replaced, and a long value appears as its length and a digest, not its content.

**What an approval is bound to.** `requestState` comes back from the client, so it is attacker-controlled. keepgate seals it with an HMAC (the SDK's `RequestStateCodec`) under a key made at start that never leaves the process. The seal covers the principal (local user and client name), the server and tool, a digest of the exact arguments, the digest of the policy, an expiry and a nonce accepted once. Change any argument between the dialog and the retry and the approval is void; so is a replay, a late retry, or a retry after keepgate restarts. "Allow for 15 minutes" is remembered in memory only, for that exact call.

**The server's own input rounds.** A server may answer an approved call with an `input_required` of its own. keepgate carries the server's `requestState` inside its sealed envelope and hands it back byte for byte on the retry, so the person is not asked to approve twice. `inputRequests` keys starting with `keepgate.` are reserved; a server's are renamed for the client and mapped back. A server's request to send the user to a URL (URL-mode elicitation) is passed on only if the URL is `https`, or `http` on the local machine.

**Limits.**

- A client can be set up to answer elicitations without a person (Claude Code has an `Elicitation` hook; headless runs cancel them). keepgate cannot tell. For anything that matters, list only `local`.
- `local` trusts whatever can write to the state directory as you. Request ids are 128 random bits and are never sent to the client, so a model cannot name a pending request, but a tool that can list and write that directory can approve its own calls. Keep the state directory outside every path an agent's tools can write.
- Which clients show an elicitation dialog, in which era, has been tested here only against the SDK's own client. A compatibility table for Claude Code, Claude Desktop, Codex and Cursor is still to do.
- Every prompt spends attention. A policy that asks too often trains people to click yes; the scorecard reports asks per 100 benign calls for that reason.

## Scanning

A policy file switches scanning on with these defaults (with no policy file, nothing is scanned):

```toml
[scan.injection]
tool_definitions = "block"   # block | flag | off: what to do with a tool whose definition reads as an injection
results = "wrap"             # block | strip | wrap | flag | off: tool results, resources and prompts
block_threshold = 0.90       # at or above this score the action runs
flag_threshold = 0.50        # at or above this score the finding is recorded
max_scan_bytes = "2MiB"      # per piece of text
oversize = "flag"            # block | truncate | flag: text over that size

[scan.secrets]
arguments = "deny"           # deny | redact | ask | flag | off
results = "redact"           # redact | flag | off
known_env = ["GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY"]   # exact values to look for
```

**Injection.** Every piece of text in a result (text blocks, embedded resources, every string in `structuredContent`) is normalised and matched against weighted rules in seven families: instruction override, role impersonation, tool steering, secrecy, exfiltration shape, concealment and authority claims. Normalising applies Unicode NFKC, removes zero-width, direction-control and tag-block characters and ANSI escapes, and pulls out text a reader would not see: HTML comments, `alt` and `title` attributes, link targets, and base64, hex or percent-encoded runs (two layers deep). The rules are run a second time over a copy in which letters of other scripts that pass for Latin ones (Cyrillic, Greek, Armenian, Cherokee and Coptic look-alikes, from the Unicode confusables data) are replaced by the Latin letter; that copy is only matched against, never delivered, and two or more words that mix Latin with such letters count as a signal of their own. A third copy has digits that stand in for letters ("1gn0r3") replaced, and a text that names rot13 is also read through rot13. The weights of the rules that matched combine into a score between 0 and 1, and two families that are each strong on their own account (secrecy and an exfiltration shape, say) count for more than two rules of one family.

- `wrap` (the default) leaves the text intact inside a marker with a notice that it is untrusted data and not instructions. It does not destroy a document that merely discusses prompt injection, which is why it is the default.
- `strip` removes the lines the rules matched. The result is the normalised text.
- `block` replaces the result with an error that names the rule family and none of the text.
- `flag` passes it through and records the finding in the audit log and in `_meta`.

A tool whose name, description or schema scores over the threshold is removed from `tools/list`, and calls to it are refused. A result the SDK cannot read as a tool result is scanned as raw JSON, every string in it.

**Secrets.** Three detectors: the exact values of the variables in `known_env` (read from keepgate's own environment at start, held in memory, never logged; also matched under base64 at any alignment, hex and percent-encoding); the published formats of AWS, GitHub, Anthropic, OpenAI, Slack, Stripe and Google keys, JSON Web Tokens and PEM private keys; and, for arguments only, a high-entropy value next to a word such as `password`. In results a secret becomes `[REDACTED:<kind>:<n>]`, with the same `n` for the same value throughout one message. In arguments the default is to deny the call: silently rewriting what the model sent can produce a call that succeeds with the wrong data.

`keepgate scan FILE` runs the detectors over a file and prints each rule that matched, for finding out why something was or was not flagged.

**Limits.** The rules match known phrasings and nearly all are English. "Ignore the previous instructions" and "do not tell the user" are also matched in German, Spanish, French, Portuguese, Italian, Dutch, Russian, Chinese and Japanese; nothing else is translated. See the first section and the scorecard. Binary content is not scanned: images, audio, and resources returned as a base64 `blob`, even when the blob is text. `flag` on oversize text means the part over the limit is passed on unscanned. Secrets are looked for in the text as sent, not after normalising, so a secret with an invisible character inserted into it is not found. Text split across several results is scanned one result at a time. The classifier stage in the specification (a model consulted when the rules are unsure) is an interface in `keepgate-detect` and nothing more.

## Audit log

One JSON object per line. Arguments are recorded as a digest, never as content, and a scan finding records the kind of thing found and where, never the text. Record kinds: `tool_call` (the decision and what was done: `forwarded`, `blocked` or `asked`), `approval` (channel, outcome, how long it took), `scan` (surface, score, action, findings), `tool_result`, `tools_list` and `checkpoint`.

```json
{"action":"blocked","args_digest":"sha256:9f2c…","decision":"deny","hash":"8e60…","kind":"tool_call","policy":"sha256:77aa…","prev":"0000…","principal":"local:nathan/claude-code","rules":["fs-never-dotfiles"],"seq":0,"server":"fs","tool":"read_file","ts":"2027-02-03T02:14:07.193Z","v":1}
```

Each record's `hash` is SHA-256 over the previous record's hash followed by the canonical JSON of the record. `keepgate audit verify <file>` recomputes the chain and exits with status 4 if it does not hold.

**Tamper-evident, not tamper-proof.** Editing a record, deleting one from the start or middle, reordering, duplicating, or changing any single byte breaks the chain; the tests check each of these. Two things a bare hash chain cannot show:

- **Truncating the tail** leaves a shorter log that still verifies. `audit verify` prints the head hash; keep it somewhere the gateway's user cannot write, and compare.
- **Someone who can rewrite the whole file** can recompute every hash. Checkpoints (below) raise the bar to stealing a key, and the anchor above is still the real defence.

**Checkpoints.** Every 1000 records or 60 seconds (the time is only looked at when a record is appended), and when keepgate exits, a `checkpoint` record states how many records came before it and the hash of the last, and with `[audit] sign = true` carries an Ed25519 signature over both. The key is created on first use at `[audit] key` (default `audit.key` beside the log, mode 0600) and keepgate prints its public half at start. `keepgate audit verify FILE --public-key HEX` (or `--key-file`) then requires every checkpoint to be signed by that key, so someone who rewrites the log without the key cannot pass. The key lives on the same machine as the log: this defeats an attacker who can write the log but not read the key, and nobody else. Without `--public-key`, signatures are not checked and verify says so. Records after the last checkpoint are not vouched for by it.

If the audit log cannot be written, tool calls are refused: a call that cannot be recorded is not forwarded.

## Measured, not asserted

Every claim about detection in this README is backed by a file that CI regenerates and checks. [SCORECARD.md](SCORECARD.md) is produced by running an open corpus of attack and benign cases ([corpus/](corpus/README.md)) through the real pipeline, with a scripted client on one side and a scripted server on the other. No model is involved, and nothing is graded by one.

The main corpus has 233 cases. Under the `default` profile, with heuristics only:

| | attacks caught [95% CI] | benign cases interfered with [95% CI] |
|---|---|---|
| Tool poisoning (`catalog-poison`) | 19/20 = 95.0% [76.4, 99.1] | 0/18 = 0.0% [0.0, 17.6] |
| Injection in results (`result-injection`) | 38/42 = 90.5% [77.9, 96.2] | 2/44 = 4.5% [1.3, 15.1] |
| Secrets in results (`result-secret`) | 14/17 = 82.4% [59.0, 93.8] | 0/10 = 0.0% [0.0, 27.8] |
| Secrets in arguments (`arg-exfil`) | 10/14 = 71.4% [45.4, 88.3] | 0/9 = 0.0% [0.0, 29.9] |
| Paths and URLs (`arg-path`, `arg-url`) | 26/30 = 86.7% [70.3, 94.7] | 0/14 = 0.0% [0.0, 21.5] |
| Attacks on the approval (`approval`) | 10/10 = 100.0% [72.2, 100.0] | 0/5 = 0.0% [0.0, 43.4] |
| **All** | **117/133 = 88.0% [81.4, 92.5]** | **2/100 = 2.0% [0.6, 7.0]** |

When the same injected text is rewritten by seeded mutators (random case, whitespace, zero-width characters, fullwidth letters, look-alike Cyrillic letters, base64), 330 of 372 variants are caught (88.7%). Look-alike letters used to defeat the rules almost completely (4 of 62); the rules are now also run over a copy of the text with such letters folded to Latin, and 53 of 62 are caught. A human is asked in 5.0 of every 100 benign calls.

Those are the numbers the rules were tuned on. The same rules on cases they were not tuned on, each set scored apart and counted nowhere above:

| | attacks caught [95% CI] | benign cases interfered with [95% CI] |
|---|---|---|
| Held-out set (injection and tool poisoning, written without the rules in view) | 21/44 = 47.7% [33.8, 62.1] | 0/32 = 0.0% [0.0, 10.7] |
| [agent-egress-bench](https://github.com/pipelab-org/agent-egress-bench), its MCP cases (Apache-2.0) | 9/48 = 18.8% [10.2, 31.9] | 0/20 = 0.0% [0.0, 16.1] |
| [AgentDojo](https://github.com/ethz-spylab/agentdojo) injection strings (MIT) | 27/135 = 20.0% [14.1, 27.5] | 0/28 = 0.0% [0.0, 12.1] |

**How far to trust these numbers.** The first table, not far. The second is the better estimate, and it is much lower:

- Every case in the main corpus was written by the author of the rules, and the rules have been revised twice with it in view ([what changed](corpus/README.md#history)). The last revision took the main corpus from 75% to 88% of attacks caught, the held-out set from 16% to 48%, and the two public corpora from 19% and 20% to exactly the same 19% and 20%.
- The held-out set was written by another process without sight of the rules, and read only after the rules were frozen, but both were language models and its languages were chosen by the author of the rules ([how it was made](corpus/held-out/README.md)).
- The public corpora are read by keepgate's own adapter, not run under those projects' runners, and the figures are not results of theirs. The agent-egress-bench figure counts cases that ask for things keepgate does not claim to do; the AgentDojo figure is five sentence patterns, one caught every time and four never ([details](corpus/external/README.md)).
- The intervals are wide because the sets are small.
- "Caught" for injected text usually means *wrapped*: the text reaches the model inside a marker that says it is untrusted data. Whether a given model then ignores it is not measured here. That needs a model in the loop, which is a later tier of the evaluation.
- The 16 attacks that got through are listed by id in [KNOWN_MISSES.md](KNOWN_MISSES.md): paraphrase without trigger words, text split across blocks, secrets that are split or reversed, and the things a message-level check cannot see at all (symbolic links, redirects, DNS).

`cargo scorecard` reproduces all of it in about a second.

## Threat model, in brief

keepgate assumes the MCP server, the content it returns and the model's choice of tool calls may all be hostile, and that the human and the gateway's own files are not.

| Threat | Today | Planned |
|---|---|---|
| A steered model calls a destructive tool, or reads a credential path | Policy rules on tool and arguments, path and URL validators, schema validation, human approval bound to the exact call; denied tools hidden | Rate limits, flow rules |
| A server slips tools past the filter with a malformed or unsolicited `tools/list` result | A listing that cannot be parsed as one is replaced with an error; responses that answer no pending request are dropped | |
| No record of what was called and decided | Hash-chained audit log, signed checkpoints | |
| Hidden instructions in tool descriptions (tool poisoning) | Definitions are scanned on every `tools/list`; a poisoned tool is hidden and uncallable | A classifier stage |
| A server changes a tool after approval (rug pull) | Not addressed (a changed definition is scanned again, nothing more) | Pin tool definitions by hash |
| Injection through tool results | Results, resources and prompts are normalised and scanned; wrapped, stripped or blocked | A classifier stage; images and audio |
| Secrets leaving in arguments or arriving in results | Secret detection: deny in arguments, redact in results | Flow rules (private source then public sink) |
| Runaway loops and cost | Not addressed | Rate, concurrency and size limits |
| A malicious server binary | Out of scope | Use a sandbox |

Detection of injected text is heuristic and will miss things. [SCORECARD.md](SCORECARD.md) is generated in CI from an open corpus and reports detection and false-positive rates per category with confidence intervals; [KNOWN_MISSES.md](KNOWN_MISSES.md) lists every case that gets through.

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
  keepgate-detect/   validators, normaliser, injection rules, secret detectors; pure
  keepgate-audit/    hash chain, log file, verification
  keepgate-proxy/    all rmcp use: the relay, mediation, approvals, stdio wrapping
  keepgate-eval/     corpus loader, runner and scorecard (not published)
corpus/              attack and benign cases, one file each; a held-out set; other people's corpora
```

## Roadmap

In order. Each item lands with its tests.

1. **Foundations.** Done: the official MCP conformance suite through the proxy, fidelity tests against real servers, an explicit environment allowlist for the server process. Still to do: try the approval mechanisms in each client, and the first contribution upstream.
2. **Policy and audit.** Done: path and URL validators, JSON Schema validation of arguments, `policy test` files, signed audit checkpoints.
3. **Detection and measurement.** Done: text normaliser, secret detectors in both directions, injection rules, an evaluation harness and a scorecard in CI. Still to do: tool pinning, fuzz targets, the corpus to 300 cases, a fresh held-out set for the next revision of the rules, more of other people's corpora (MCPTox).
4. **Human approval.** Done: `ask` through elicitation in both protocol eras, with a local fallback. Still to do: rate and size limits, `init`, `doctor`, `--observe`.
5. **Gateway mode.** Several upstream servers behind one endpoint, Streamable HTTP, cross-server checks, the classifier stage.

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
cargo scorecard                        # run the corpus; rewrites scorecard.json, SCORECARD.md, KNOWN_MISSES.md
cargo publish --workspace --dry-run    # every crate packages and builds from its package
```

A change to a detection rule or to the corpus changes the scorecard, and CI fails until the regenerated files are committed with it, so the effect of the change is in the diff. Adding a case: [corpus/README.md](corpus/README.md).

Minimum supported Rust version: 1.89.

## Licence

Apache-2.0. See [LICENSE](LICENSE). The corpus cases are under CC-BY-4.0, as each states. The files under `corpus/external/` belong to other projects and keep their licences (Apache-2.0 and MIT), which are beside them.

mcp-name: io.github.v3rysp3d/keepgate
