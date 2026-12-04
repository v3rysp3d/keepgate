# Upstream notes for rmcp

Things keepgate ran into while building on [`rmcp`](https://github.com/modelcontextprotocol/rust-sdk), kept as candidates for upstream issues or pull requests. Checked against `rmcp` 3.12.1.

Nothing here has been filed. Before filing any of it, search the tracker: several of these overlap with open issues, and reviewing an existing pull request is better than opening a duplicate.

**Summary so far:** no crash or incorrect behaviour found. One gap (no proxy example) and a set of measured fidelity losses when a message is parsed into the model types and serialised again.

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

## 3. A response cannot be typed without knowing its request

**Kind:** design note for rust-sdk issue #1510 (middleware and extension points).

`ServerResult` is an untagged union, so a transport-level relay sees a response as "whichever variant parsed first". To act on a `tools/list` result the relay has to remember which request ids were `tools/list` and then check that the response parsed as `ListToolsResult`. keepgate does that, and treats a mismatch as hostile: a `tools/list` response that is not a `ListToolsResult` is replaced with an error rather than forwarded for a more lenient client to interpret.

A helper that deserialises a response *given the method of its request* (the client service already does the equivalent internally) would remove the guesswork for middleware and proxies.

## 4. Roles need the service features

**Kind:** minor; overlaps rust-sdk issue #1567.

`RoleClient` and `RoleServer` live behind the `client` and `server` features, and the `server` feature pulls in `schemars`. A relay that only uses transports and model types still has to enable both.
