# Fuzz targets

keepgate reads untrusted bytes from both sides: a hostile server and a hostile client. A panic in the gateway is a denial of service of everything behind it, and a place where the gateway and a peer read one message differently is a way round a check. These targets look for both with [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer).

This directory is its own Cargo workspace. It needs a nightly toolchain and is not part of `cargo test --workspace`. Every bug a target has found has a regression test in the ordinary test suite, named in the test's comment.

## Running

```bash
cargo install cargo-fuzz
rustup toolchain install nightly

fuzz/run.sh 60                    # every target, 60 seconds each
fuzz/run.sh 600 relay_wire        # one target, ten minutes
FUZZ_JOBS=4 fuzz/run.sh 600 injection secrets
```

`run.sh` writes the seeds first (`seed.py`, below), gives each target its dictionary and input size, and stops at the first target that fails. A failing input is left in `fuzz/artifacts/<target>/`; `cargo +nightly fuzz run <target> fuzz/artifacts/<target>/<file>` runs it again, and `cargo +nightly fuzz tmin <target> <file>` shrinks it.

By default the targets are built without a sanitizer (`FUZZ_SANITIZER=none`): every keepgate crate forbids `unsafe`, so AddressSanitizer could only find faults in dependencies, and it roughly halves the speed of the slow targets. `FUZZ_SANITIZER=address fuzz/run.sh …` turns it on. Integer overflow checks are on in either case (`fuzz/Cargo.toml`).

CI builds every target on each pull request, so they cannot rot, and runs each for a minute on the weekly schedule and on manual dispatch (`.github/workflows/ci.yml`).

## The targets

Each checks more than "does not panic". The invariants are in the comment at the top of each file under `fuzz_targets/`; in short:

| Target | Untrusted input | What must hold |
|---|---|---|
| `relay_wire` | Arbitrary bytes from the client and from the server, interleaved, through the real relay under four configurations | Everything the relay writes is a line holding one JSON-RPC object. Nothing reaches the server as a call, a resource read or a prompt request unless the gateway read it as one. Fed the mediated requests it passed on, the relay passes them on unchanged (decode and encode round-trip). No call the policy denies by name or by a wildcard rule reaches the server, nor an argument value holding a secret. A plain-http URL elicitation does not reach the client, as a request, inside a request for input in answer to anything, in the state of a task or in an error. The audit log it wrote verifies. It finishes when both sides close |
| `relay_result` | Arbitrary JSON as the result of a tool call, a resource read or a prompt | The request is answered exactly once. No text the scanners cover reaches the client holding the known secret (plain, base64 or hex) or a provider-format secret, and no member name of the structured content or of `_meta` does either. Under a size cap, nothing larger than the cap plus its allowance is passed on |
| `relay_ids` | Sessions of well-formed messages whose ids collide: the client reuses the id of a request in flight (as written, under another spelling such as `"0x1"` for `1`, after cancelling it, while it is held for approval), and the server answers, with a secret and an instruction in every result, error, log message and sampling prompt, by way of a task, and in messages the SDK cannot read (a member written twice) | Checked against a model of what the client has in flight, after every message. No request reaches the server under an id in use. Nothing is delivered as an answer unless a request is in flight under its id, then once, and never to a cancelled request. An answer to a call, a resource read, a prompt request or a request about a task, and every error, holds no secret and no unmarked instruction; a listing is filtered. No plain-http URL reaches the client in a request for input, the state of a task or an error, whatever it answers. The answer to a request in flight is not dropped. Nothing else the client is sent holds the secret |
| `relay_catalog` | Arbitrary tool listings, with one known-poisoned definition placed among them | No tool is listed that was not offered, or that the policy denies outright. The poisoned definition is never listed and its name cannot be called, wherever it stands and whatever shares its name. The same listing twice is passed on the same. With pins enforced, a tool changed after it was listed is hidden and cannot be called |
| `normalize` | Arbitrary text | Normalising twice equals normalising once. Spans of hidden pieces lie in the text on character boundaries. The fold of look-alike letters maps back to character boundaries in order; the leetspeak fold keeps the length |
| `injection` | Arbitrary text, and each string of arbitrary JSON | The score is in [0, 1]. Finding spans can be cut out of the normalised text. Scanning is a function of its input. Stripping nothing changes nothing |
| `secrets` | Arbitrary text and JSON strings, with known secrets of three shapes | Findings are ordered, disjoint and on character boundaries. Redaction returns something exactly when there is a finding. Redacted text holds no known secret in any encoding the scanner claims, and a second scan finds nothing. The base64, hex and percent codecs round-trip |
| `policy_eval` | Arbitrary calls against a fixed policy using every operator and wildcard pointers | The decision is the most severe matching rule's, or the default. Rule order changes nothing. A rule matches in the whole policy exactly when it matches alone. Every reported wildcard match is a real place in the arguments. A tool hidden as denied outright is denied |
| `policy_toml` | Arbitrary text as a policy file and as a `policy test` file | Parsing is a function of the text. A policy that loads evaluates calls, and its limits describe themselves |
| `pin_hash` | Arbitrary JSON read as a tool definition | Every listable tool has a real digest. Member order does not change it; a new description or schema member does. The definition kept in `pins.json` hashes to the pin after a round trip |
| `canonical_json` | Arbitrary JSON | Every parsed value has a canonical form, which parses back to an equal value and is its own canonical form. Member order does not change it |
| `arg_schema` | An arbitrary JSON Schema (a server's `inputSchema`) and instance | Validation is a function of its input, and what it reports is short |
| `audit_verify` | Arbitrary bytes as an audit log, as they are and with the hashes made right so the checks behind the hash are reached | A log that verifies has one record per line and the head it reports. A key never makes verification accept more. A log that verifies can be opened and appended to, and still verifies. Opening never panics |

The four `relay_*` targets and `audit_verify` go through the public API only (`relay_streams`, `Mediator`, `AuditLog`, `verify`), so they exercise what a deployment runs, including `rmcp`'s framing and message types.

## Seeds and dictionaries

`seed.py` writes seed inputs to `fuzz/corpus/<target>/` from the evaluation corpus: every case's scripted replies and calls, the policy profiles and examples, and the strings of other people's corpora. That directory is not committed; it is a function of `corpus/`, and the fuzzer adds to it.

`dict/` holds three small libFuzzer dictionaries: JSON-RPC, MCP, JSON Schema and audit-record tokens; the characters and phrases the normaliser and the detectors act on; and policy-file tokens.

## What these do not cover

- The HTTP listener and gateway mode, which do not exist yet.
- Timing: a target has a 30-second timeout for one input, which finds a hang and not a slow path. Nothing here measures how scanning time grows with input size.
- The child-process transport and the `local` approval channel's files, which need a real process and a real directory.
- Surfaces the scanners do not claim: image and audio data, `_meta` as text that could be an injection, the listings of resources and prompts, and the answers to requests keepgate does not mediate. `relay_result` checks the text and the member names the scanners cover and nothing else. JSON-RPC errors, notifications and the requests a server makes of the client are scanned, and `relay_ids` sends a fixed secret and a fixed instruction through each; none of the targets feeds them arbitrary text.
