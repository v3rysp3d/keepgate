# Upstream notes for rmcp

Things keepgate ran into while building on [`rmcp`](https://github.com/modelcontextprotocol/rust-sdk), kept as candidates for upstream issues or pull requests. Checked against `rmcp` 3.12.1.

Nothing here has been filed. Before filing any of it, search the tracker: several of these overlap with open issues, and reviewing an existing pull request is better than opening a duplicate.

**Summary so far:** no crash or incorrect behaviour found. One gap (no proxy example), a set of measured fidelity losses when a message is parsed into the model types and serialised again, and two transport behaviours a relay author should know about (sections 5 and 6). The losses were first measured with hand-written messages; they have since been checked against the official conformance suite and three published servers, and the numbers are in section 2.

## 1. There is no proxy or forwarding example

**Kind:** documentation / example. **Candidate for a first PR.**

The SDK has client and server examples but nothing that shows how to forward between a client and a server. keepgate's relay (`crates/keepgate-proxy/src/relay.rs`) does this at the transport level in about 300 lines: it pumps `ClientJsonRpcMessage` and `ServerJsonRpcMessage` between an `AsyncRwTransport<RoleServer, …>` and a `TokioChildProcess`, without using the service layer at all. A cut-down version, without policy or audit, would make a self-contained example.

Two things worth saying in such an example, because they are not obvious from the docs:

- `Transport::send` returns a `'static` future, so sends can be queued and driven in order while `receive` is polled in the same `select!`. That gives backpressure in both directions without extra tasks.
- A relay built this way works for both protocol eras with no configuration, because it never takes part in the lifecycle.

## 2. What typed forwarding drops or changes

**Kind:** data for the existing discussion (rust-sdk issue #1351 says `CallToolResult` has no catch-all; #1510 tracks extension points). **Not a bug report.**

Each line below was observed by sending the message through keepgate's relay with an allow-all policy and comparing what came out. The repro for all of them is the same four lines:

```rust
let text = r#"<the message>"#;
let message: rmcp::model::ServerJsonRpcMessage = serde_json::from_str(text)?; // or ClientJsonRpcMessage
let forwarded = serde_json::to_string(&message)?;
assert_eq!(serde_json::from_str::<serde_json::Value>(text)?, serde_json::from_str::<serde_json::Value>(&forwarded)?);
```

Dropped, because the field is not in the model type:

| Message | Lost |
|---|---|
| `tools/call` request | unknown members of `params` |
| `resources/read` request | unknown members of `params` |
| `initialize` request | unknown members of `clientInfo` (unknown *capabilities* are kept) |
| `tools/call` result | unknown top-level members; unknown members of a content block |
| `tools/list` result | unknown members of a tool, including `execution` (`{"taskSupport": "optional"}`, sent by `2025-11-25` servers that support task-augmented calls) |
| `resources/read` result | unknown members of a content entry |
| `sampling/createMessage` request | unknown members of `params` |

The `execution` case is the one most likely to matter in practice and should be checked against the `2025-11-25` schema before raising it: if that revision defines `Tool.execution`, a proxy built on `rmcp` silently removes a specified field for legacy servers.

Changed in spelling but not in value:

| Message | Change |
|---|---|
| `notifications/progress` | `"progress": 3` is forwarded as `"progress": 3.0` (the field is an `f64`). Same for `total`. |
| content block annotations | `"priority": 1` becomes `"priority": 1.0` |
| `ping` request | `"params": {}` is forwarded without `params` |

A JSON consumer treats `3` and `3.0` as the same number, so this is harmless for the reference clients. It would break a client that decodes these fields into an integer type.

Preserved (worth knowing, because it is the opposite of the above): a result that fails to parse as any known result type falls through to `CustomResult` and is forwarded verbatim, unknown members and all. For example a `tools/call` result whose content has an unknown block type (`{"type": "video"}`) passes through untouched. A proxy that inspects typed results has to handle that case on purpose, or it will forward content it never looked at. keepgate records such results as `unrecognised` today and will need to scan or block them once it scans results.

keepgate pins these behaviours in `crates/keepgate-proxy/tests/wire.rs` (`known_differences_from_byte_for_byte_forwarding`), so a change in `rmcp` shows up as a test failure.

### Measured against the conformance suite and real servers

**Conformance suite** (`@modelcontextprotocol/conformance` 0.2.0-alpha.12, both requirement sets, both legs, every JSON-RPC message relayed through keepgate; method and tables in `conformance/README.md`). 95 of 96 scenarios are unchanged check by check. What the typed relay did to the suite's traffic:

| Message | Change | Effect on the suite |
|---|---|---|
| `tools/call` request with the removed `task` parameter (tasks extension) | `params.task` dropped | Changes one verdict: `sep-2663-legacy-task-param-ignored` goes from fail to pass, because the server under test never sees the parameter. The only verdict keepgate changes. |
| `InputRequiredResult` whose `inputRequests` hold an `elicitation/create` with no `mode` | `"mode": "form"` added | None. `ElicitRequestParams` is an enum tagged by `mode`, so a missing `mode` is read as the form variant and written back with the tag. |
| `InputRequiredResult` whose `inputRequests` hold a `roots/list` with `"params": {}` | `params` dropped | None |
| An error with `"id": null` | `id` omitted | None. This follows the `2026-07-28` text, which makes `id` optional on such errors. JSON-RPC 2.0, which the `2025-11-25` revision defers to, says the member is required and `null`. A relay cannot tell which era an id-less error belongs to, so `rmcp` could not do otherwise without more context; worth a sentence in the docs. |

The first row is the argument for an opt-in catch-all on request params: a proxy between a newer client and an older server silently changes which parameters the server sees.

**Real servers** (`@modelcontextprotocol/server-filesystem` 2.4.1, `@modelcontextprotocol/server-everything` 2.4.0, `mcp-server-fetch` 2026.11.27; scripted sessions in both eras; `crates/keepgate/tests/fidelity.rs`). 69 messages compared:

- 61 are the same JSON value, with the members the protocol defines in a different order;
- 8 differ only in a number written back as a float: `progress` and `total` in `notifications/progress` (`1` becomes `1.0`), and `annotations.priority`;
- none lost a field. In particular every tool definition these servers publish (`title`, `icons`, `annotations`, `inputSchema`, `outputSchema`) survives intact. None of them sends `Tool.execution`, so that case is still only covered by the hand-written test.

**Member order needs `preserve_order`.** With `serde_json`'s default map, every free-form object a message carries (`inputSchema`, `outputSchema`, `arguments`, `structuredContent`, `_meta`) is forwarded with its members sorted by name. Nothing breaks, but a model reads a tool's schema in the order it is written, and a proxy that reorders `properties` has changed what the model sees. keepgate turns on `serde_json/preserve_order` for this reason, after which all 161 free-form objects in the real-server run are byte-identical. A proxy example upstream should say so.

## 3. A response cannot be typed without knowing its request

**Kind:** design note for rust-sdk issue #1510 (middleware and extension points).

`ServerResult` is an untagged union, so a transport-level relay sees a response as "whichever variant parsed first". To act on a `tools/list` result the relay has to remember which request ids were `tools/list` and then check that the response parsed as `ListToolsResult`. keepgate does that, and treats a mismatch as hostile: a `tools/list` response that is not a `ListToolsResult` is replaced with an error rather than forwarded for a more lenient client to interpret.

A helper that deserialises a response *given the method of its request* (the client service already does the equivalent internally) would remove the guesswork for middleware and proxies.

## 4. Roles need the service features

**Kind:** minor; overlaps rust-sdk issue #1567.

`RoleClient` and `RoleServer` live behind the `client` and `server` features, and the `server` feature pulls in `schemars`. A relay that only uses transports and model types still has to enable both.

## 5. The stdio transport answers an unreadable message itself, in both roles

**Kind:** behaviour note; possibly a question for the maintainers.

When `AsyncRwTransport::receive` reads a line it cannot parse, it writes `{"jsonrpc":"2.0","error":{"code":-32600,"message":"Invalid request"}}` back to the peer and carries on (`transport/async_rw.rs`, `pending_error_response`). Two consequences for a relay built on transports:

- The answer is written from inside `receive`, not through `Transport::send`. A relay that believes every outgoing message passes through its own loop is wrong about this one. It carries nothing from the other side, so keepgate accepts it, but it is a path around the relay and is listed here for that reason.
- It happens in the client role too. A relay's upstream transport, reading a line from the *server* that is not a JSON-RPC message, sends that error to the server. JSON-RPC defines error responses for requests; a server that receives an unsolicited error object with no `id` has no request to match it to. Observed when the conformance tunnel fed keepgate an OAuth error document where a response was expected. Harmless with the reference servers, which ignore it. Dropping the unreadable line silently in the client role, or logging it, would be more conventional.

## 6. A relay drops what the transport cannot parse

**Kind:** note for the proxy example (section 1).

Following from section 5: a message that does not parse into `ClientJsonRpcMessage` or `ServerJsonRpcMessage` never reaches the relay, so it is never forwarded. For a security gateway that is the right behaviour (nothing is forwarded that was not understood). For a general-purpose proxy it means a client that sends a malformed request gets the transport's generic `-32600` and not the server's own, possibly more specific, error. The conformance suite's negative tests did not show a difference, because the malformed requests it sends are either still parseable by the model types or are rejected by the reference server with the same code.
