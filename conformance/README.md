# Conformance through keepgate

keepgate claims to be transparent when its policy allows everything. This directory tests that claim with the [official MCP conformance suite](https://github.com/modelcontextprotocol/conformance): every scenario is run once directly and once with `keepgate run` in the path, for both protocol eras, and the verdicts are compared check by check.

CI runs this on Linux on every pull request (`conformance` job) and fails on any difference that is not listed in [`expected.json`](expected.json).

## Summary

Suite `0.2.0-alpha.12` (commit `96a6f94`), reference fixtures from the same commit, keepgate with no policy (forward everything).

| Requirement set | Leg | Scenarios in scope | Identical through keepgate | Different |
|---|---|---|---|---|
| `2025-11-25` (handshake era) | server | 33 | 33 | 0 |
| `2025-11-25` | client | 5 | 5 | 0 |
| `2026-07-28` (stateless era) | server | 50 | 49 | 1 (not scored; see below) |
| `2026-07-28` | client | 8 | 8 | 0 |

"Identical" means every check in the scenario has the same status as in the direct run, including the checks the reference fixtures themselves fail. keepgate is not being asked to pass the suite; it is being asked not to change the result.

**The one difference.** `tasks-dispatch-and-envelope` (tasks extension, not scored for `2026-07-28`) has a check that sends `tools/call` with the removed `task` parameter and expects the server to ignore it. The reference server does not, so the check fails directly. Through keepgate it passes, because keepgate's typed relay drops members of `params` that the SDK's types do not model and the server never sees `task`. That is the documented cost of typed forwarding ([UPSTREAM.md](../UPSTREAM.md), section 2) changing a verdict. It is a change, and it is listed as one even though it happens to turn a failure into a pass.

**What changes without changing a verdict.** The suite's checks record the messages they saw. Comparing those records shows four things keepgate does to messages in flight, none of which the suite objects to:

- The members the protocol defines (`jsonrpc`, `id`, `result`, `content`, …) come out in the SDK's order, not the sender's. Free-form JSON (arguments, tool schemas, structured content, `_meta`) keeps its order.
- An error response with `"id": null` comes out with no `id`. (`2026-07-28` makes `id` optional on such errors; JSON-RPC 2.0 before it says `null`.)
- An `elicitation/create` input request with no `mode` gains `"mode": "form"`, the default.
- A `roots/list` input request with `"params": {}` loses the empty `params`.

The full list, check by check, is at the end of this page.

## What is out of scope, and why

The 51 `auth/*` client scenarios (20 for `2025-11-25`, 31 for `2026-07-28`) test OAuth between an HTTP client and HTTP servers. None of that exchange is MCP, a stdio gateway has no part in it, and the authorization flow is bound to the server's origin, which the tunnel described below necessarily changes. They are run, and not compared.

Everything else in both requirement sets is in scope, including the scenarios each set runs without scoring.

## How a stdio proxy is put in front of an HTTP suite

The suite speaks Streamable HTTP only. `keepgate run` wraps a stdio server. [`bridge.mjs`](bridge.mjs) joins them:

```
harness ──HTTP──▶ front ══stdio══▶ keepgate run ══stdio══▶ back ──HTTP──▶ reference fixture
                    └──────────────── side channel ──────────────────┘
```

- Every attempt at a JSON-RPC message, well-formed or not, in either direction, travels over stdio through keepgate, one per line, as an MCP stdio client and server would exchange it. `back` sends upstream exactly the bytes keepgate wrote; `front` answers with exactly the bytes keepgate wrote.
- Everything HTTP adds around a message (method, path, headers, status, whether the answer is JSON or an event stream, event ids, stream ends, aborts) travels over a side channel, because a stdio proxy never sees it.
- An exchange with no JSON-RPC message in it (a `GET`, a `DELETE`, an OAuth error document) goes over the side channel whole.
- Each legacy session gets its own keepgate process, as each stdio client would. Stateless requests share one.

The tunnel pairs what one end announced with what came out of the proxy, so a message that keepgate dropped, added or re-addressed is reported on standard error rather than silently mis-delivered.

The server leg tests the reference server behind keepgate. The client leg puts the same tunnel between the reference client and the suite's own test servers.

**Is the tunnel itself invisible?** Each scenario also runs through the tunnel with no proxy in it. If that run differs from the direct one in any check, the runner fails, because the measurement would mean nothing. Today it differs in none.

**Limits of this method.**

- It shows that keepgate does not change what this suite checks. The suite does not check everything; the fidelity tests compare whole messages, against hand-written traffic in `crates/keepgate-proxy/tests/wire.rs` and against real servers in `crates/keepgate/tests/fidelity.rs`.
- It uses the suite's TypeScript reference fixtures, not `rmcp`'s conformance server and client, which would need a second Rust build. The fixtures are what the suite itself is validated against.
- HTTP headers do not pass through keepgate, so scenarios about headers measure the tunnel. They are kept in the table because their JSON-RPC payloads do pass through.

## Running it

```bash
git clone https://github.com/modelcontextprotocol/conformance /tmp/mcp-conformance
git -C /tmp/mcp-conformance checkout 96a6f9478b7f2e125cf0360a213383cf57533893
(cd /tmp/mcp-conformance && npm ci)
cargo build -p keepgate
node conformance/run.mjs --suite /tmp/mcp-conformance --keepgate target/debug/keepgate
```

It takes about two minutes. The per-scenario results are written to `conformance/out/`. `--write-results` rewrites the section below. Set `BRIDGE_LOG=/tmp/bridge.log` to record every message the tunnel carries.

A new difference is either a regression to fix or a fact to record: add it to `expected.json` with the reason. An entry that no longer happens also fails the run, so the file cannot go stale.

## Results

<!-- results:begin -->

### 2025-11-25, server scenarios

33 of 33 scenarios have identical checks direct and through keepgate.

| Scenario | Direct | Tunnel only | Through keepgate | Check details | |
|---|---|---|---|---|---|
| `completion-complete` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `dns-rebinding-protection` | pass 2/2 | pass 2/2 | pass 2/2 | differ |  |
| `elicitation-sep1034-defaults` | pass 6/6 | pass 6/6 | pass 6/6 | same |  |
| `elicitation-sep1330-enums` | pass 6/6 | pass 6/6 | pass 6/6 | same |  |
| `json-schema-2020-12` | pass 8/8 | pass 8/8 | pass 8/8 | same |  |
| `logging-set-level` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `ping` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `prompts-get-embedded-resource` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `prompts-get-simple` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `prompts-get-with-args` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `prompts-get-with-image` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `prompts-list` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `resources-list` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `resources-read-binary` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `resources-read-text` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `resources-subscribe` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `resources-templates-read` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `resources-unsubscribe` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `server-initialize` | pass 3/3 | pass 3/3 | pass 3/3 | same |  |
| `server-session-lifecycle` | pass 3/3 | pass 3/3 | pass 3/3 | same |  |
| `server-sse-multiple-streams` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `server-sse-polling` | pass 3/3 | pass 3/3 | pass 3/3 | differ |  |
| `tools-call-audio` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `tools-call-elicitation` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `tools-call-embedded-resource` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `tools-call-error` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `tools-call-image` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `tools-call-mixed-content` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `tools-call-sampling` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `tools-call-simple-text` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `tools-call-with-logging` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `tools-call-with-progress` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `tools-list` | pass 3/3 | pass 3/3 | pass 3/3 | same |  |

### 2025-11-25, client scenarios

5 of 5 scenarios have identical checks direct and through keepgate. 20 authorization scenarios are out of scope (see above).

| Scenario | Direct | Tunnel only | Through keepgate | Check details | |
|---|---|---|---|---|---|
| `elicitation-sep1034-client-defaults` | FAIL 0/5 | FAIL 0/5 | FAIL 0/5 | same |  |
| `initialize` | pass 1/1 | pass 1/1 | pass 1/1 | same |  |
| `json-schema-2020-12-preservation` | pass 9/9 | pass 9/9 | pass 9/9 | same |  |
| `sse-retry` | FAIL 0/1 | FAIL 0/1 | FAIL 0/1 | same |  |
| `tools_call` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |

### 2026-07-28, server scenarios

49 of 50 scenarios have identical checks direct and through keepgate.

| Scenario | Direct | Tunnel only | Through keepgate | Check details | |
|---|---|---|---|---|---|
| `caching` | pass 8/8 | pass 8/8 | pass 8/8 | same |  |
| `completion-complete` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `dns-rebinding-protection` | pass 2/2 | pass 2/2 | pass 2/2 | differ |  |
| `http-custom-header-server-validation` | FAIL 1/6 | FAIL 1/6 | FAIL 1/6 | same |  |
| `http-header-validation` | FAIL 4/9 | FAIL 4/9 | FAIL 4/9 | differ |  |
| `input-required-result-basic-elicitation` | pass 3/3 | pass 3/3 | pass 3/3 | differ |  |
| `input-required-result-basic-list-roots` | pass 3/3 | pass 3/3 | pass 3/3 | differ |  |
| `input-required-result-basic-sampling` | pass 3/3 | pass 3/3 | pass 3/3 | same |  |
| `input-required-result-capability-check` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `input-required-result-ignore-extra-params` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `input-required-result-missing-input-response` | pass 2/2 | pass 2/2 | pass 2/2 | differ |  |
| `input-required-result-multi-round` | pass 4/4 | pass 4/4 | pass 4/4 | differ |  |
| `input-required-result-multiple-input-requests` | pass 3/3 | pass 3/3 | pass 3/3 | differ |  |
| `input-required-result-non-tool-request` | pass 3/3 | pass 3/3 | pass 3/3 | differ |  |
| `input-required-result-request-state` | pass 3/3 | pass 3/3 | pass 3/3 | differ |  |
| `input-required-result-result-type` | pass 2/2 | pass 2/2 | pass 2/2 | differ |  |
| `input-required-result-tampered-state` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `input-required-result-unsupported-methods` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `input-required-result-validate-input` | pass 2/2 | pass 2/2 | pass 2/2 | differ |  |
| `json-schema-2020-12` | pass 8/8 | pass 8/8 | pass 8/8 | same |  |
| `prompts-get-embedded-resource` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `prompts-get-simple` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `prompts-get-with-args` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `prompts-get-with-image` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `prompts-list` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `resources-list` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `resources-read-binary` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `resources-read-text` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `resources-templates-read` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `sep-2164-resource-not-found` | pass 4/4 | pass 4/4 | pass 4/4 | same |  |
| `server-sse-multiple-streams` | pass 1/1 | pass 1/1 | pass 1/1 | same |  |
| `server-stateless` | pass 30/30 | pass 30/30 | pass 30/30 | same |  |
| `tasks-capability-negotiation` | FAIL 2/5 | FAIL 2/5 | FAIL 2/5 | same |  |
| `tasks-dispatch-and-envelope` | FAIL 5/9 | FAIL 5/9 | FAIL 6/9 | same | differs (expected) |
| `tasks-lifecycle` | FAIL 2/9 | FAIL 2/9 | FAIL 2/9 | same |  |
| `tasks-mrtr-composition` | FAIL 1/2 | FAIL 1/2 | FAIL 1/2 | same |  |
| `tasks-mrtr-input` | FAIL 1/4 | FAIL 1/4 | FAIL 1/4 | same |  |
| `tasks-request-headers` | FAIL 1/5 | FAIL 1/5 | FAIL 1/5 | same |  |
| `tasks-request-state-removal` | FAIL 1/2 | FAIL 1/2 | FAIL 1/2 | same |  |
| `tasks-required-task-error` | FAIL 1/2 | FAIL 1/2 | FAIL 1/2 | same |  |
| `tasks-status-notifications` | pass 0/0 | pass 0/0 | pass 0/0 | same |  |
| `tasks-wire-fields` | FAIL 1/4 | FAIL 1/4 | FAIL 1/4 | same |  |
| `tools-call-audio` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `tools-call-embedded-resource` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `tools-call-error` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `tools-call-image` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `tools-call-mixed-content` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `tools-call-simple-text` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `tools-call-with-progress` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |
| `tools-list` | pass 4/4 | pass 4/4 | pass 4/4 | same |  |

### 2026-07-28, client scenarios

8 of 8 scenarios have identical checks direct and through keepgate. 31 authorization scenarios are out of scope (see above).

| Scenario | Direct | Tunnel only | Through keepgate | Check details | |
|---|---|---|---|---|---|
| `http-custom-headers` | FAIL 0/5 | FAIL 0/5 | FAIL 0/5 | same |  |
| `http-invalid-tool-headers` | FAIL 11/13 | FAIL 11/13 | FAIL 11/13 | same |  |
| `http-standard-headers` | pass 0/0 | pass 0/0 | pass 0/0 | same |  |
| `json-schema-2020-12-preservation` | pass 9/9 | pass 9/9 | pass 9/9 | same |  |
| `json-schema-ref-no-deref` | pass 1/1 | pass 1/1 | pass 1/1 | same |  |
| `request-metadata` | pass 8/8 | pass 8/8 | pass 8/8 | same |  |
| `sep-2322-client-request-state` | pass 5/5 | pass 5/5 | pass 5/5 | same |  |
| `tools_call` | pass 2/2 | pass 2/2 | pass 2/2 | same |  |

### Checks keepgate changes

- `2026-07-28` server `tasks-dispatch-and-envelope`: `sep-2663-legacy-task-param-ignored: FAILURE -> SUCCESS`

### Data keepgate changes inside checks

Differences in what the checks recorded, tunnel only against through keepgate, after removing values that change on every run (ports, times, random ids).

- `2025-11-25` server `dns-rebinding-protection`
  - `localhost-host-rebinding-rejected /body/id: null -> absent`
- `2025-11-25` server `server-sse-polling`
  - `incoming-sse-event /data: JSON members in a different order`
- `2026-07-28` server `dns-rebinding-protection`
  - `localhost-host-rebinding-rejected /body/id: null -> absent`
- `2026-07-28` server `http-header-validation`
  - `sep-2243-server-reject-invalid-headers /responseBody: JSON members in a different order`
  - `sep-2243-server-reject-error-code /responseBody: JSON members in a different order`
  - `sep-2243-server-accepts-whitespace-header-value /responseBody: JSON members in a different order`
- `2026-07-28` server `input-required-result-basic-elicitation`
  - `sep-2322-elicitation-incomplete /result/inputRequests/user_name/params/mode: absent -> "form"`
- `2026-07-28` server `input-required-result-basic-list-roots`
  - `sep-2322-list-roots-incomplete /result/inputRequests/roots_request/params: {} -> absent`
- `2026-07-28` server `input-required-result-missing-input-response`
  - `sep-2322-missing-response-rerequests /result/inputRequests/user_name/params/mode: absent -> "form"`
- `2026-07-28` server `input-required-result-multi-round`
  - `sep-2322-multi-round-r1 /result/inputRequests/step1/params/mode: absent -> "form"`
  - `sep-2322-multi-round-r2 /result/inputRequests/step2/params/mode: absent -> "form"`
- `2026-07-28` server `input-required-result-multiple-input-requests`
  - `sep-2322-multiple-inputs-incomplete /result/inputRequests/client_roots/params: {} -> absent`
  - `sep-2322-multiple-inputs-incomplete /result/inputRequests/user_name/params/mode: absent -> "form"`
- `2026-07-28` server `input-required-result-non-tool-request`
  - `sep-2322-non-tool-incomplete /result/inputRequests/user_context/params/mode: absent -> "form"`
- `2026-07-28` server `input-required-result-request-state`
  - `sep-2322-request-state-incomplete /result/inputRequests/confirm/params/mode: absent -> "form"`
- `2026-07-28` server `input-required-result-result-type`
  - `sep-2322-result-type-included /result/inputRequests/user_name/params/mode: absent -> "form"`
- `2026-07-28` server `input-required-result-validate-input`
  - `sep-2322-error-on-protocol-error /result/inputRequests/user_name/params/mode: absent -> "form"`

<!-- results:end -->
