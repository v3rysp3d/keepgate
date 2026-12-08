# Security policy

keepgate is a security tool, so reports of ways around it are the most useful
bug reports it can get.

## Reporting a vulnerability

Please report privately, not in a public issue:

- Use GitHub's private vulnerability reporting: the **Security** tab of
  [v3rysp3d/keepgate](https://github.com/v3rysp3d/keepgate), then **Report a
  vulnerability**.

You should get an acknowledgement within **5 days** and a first assessment
(accepted, not a vulnerability, or need more detail) within **14 days**. keepgate is
maintained by one person, so those are targets, not guarantees; if you hear
nothing, ping the report. For an accepted report the aim is a fix or a clear
mitigation within 90 days, and a coordinated disclosure date agreed with you.
Credit is given in the release notes unless you prefer not.

Useful in a report: the keepgate version (`keepgate --version`), the policy
file, the exact call or message that gets through, and what you expected.
A failing test case in the style of `keepgate policy test` is ideal.

Only the latest release is supported until 1.0.

## What counts as a vulnerability

- A call that a policy should deny, ask about or block is forwarded, or a
  decision is recorded that does not match what was done.
- A path or URL spelled in some way that a validator calls inside or allowed
  while a real server would read it as outside or elsewhere, without the
  validator saying "unclear".
- Anything that makes the audit log verify after tampering that the
  documentation says is detected (a changed byte, a deleted or reordered
  record, a forged checkpoint without the key).
- keepgate forwarding, changing or dropping protocol messages it should not.
- An approval that is honoured for a call it was not given for: other
  arguments, another tool or caller, after its expiry, a second time, or
  without a person having answered.
- A secret in a named `known_env` variable, or one in a documented provider
  format, reaching the client in a result that was scanned with
  `results = "redact"`, or in any other place the README says is scanned
  for secrets: a member name, `_meta`, a JSON-RPC error, a log or progress
  notification, a sampling prompt or an elicitation.
- A server's answer to one request being treated as the answer to another:
  passed on unscanned, or scanned as something it is not, because of the
  ids the client or the server chose.
- A tool being listed or called under `[pins] mode = "enforce"` when one
  of its pinned members (name, title, description, input or output schema,
  annotations) is not as approved and no person accepted the change; two
  different definitions with the same pin; or `keepgate pins approve`
  accepting a definition other than the one `--hash` named.
- A call forwarded although a `[[limit]]` rate that applies to it was used
  up, or more of a result delivered than its size cap allows (beyond the
  notice and the JSON around the content, which the README says are not
  counted).
- Text from a server (a tool name, a description, a schema) changing the
  meaning of a policy `keepgate init` writes, or reaching a terminal with
  its control characters intact through `keepgate pins` or `keepgate doctor`.
- Anything enforced, or any message changed, under `--observe`; or a record
  written under it that does not say so.
- Crashes, hangs or unbounded memory use on input from the client, the
  server or the policy file.
- Secrets (signing keys, environment variables the allowlist withholds)
  leaking to a server, a log or a model-visible message.

## What keepgate does not protect against

Please read this before relying on it. These are known limits, not bugs, and
the README repeats them where they matter.

- **Injection detection is heuristic.** A prompt injection the rules have no
  pattern for is not a vulnerability; it is a case for the corpus. Send it
  as an issue or a case file. `SCORECARD.md` and `KNOWN_MISSES.md` say how
  much gets through. A way to make text the rules *do* match stop matching
  through an encoding or Unicode trick the normaliser claims to undo is a
  bug worth reporting.
- **An approval is only as good as whoever answers it.** A client that is
  configured to answer elicitation dialogs automatically approves on your
  behalf, and keepgate cannot tell. The `local` channel trusts anything that
  can write to the state directory as you.

- **It is not a sandbox.** A wrapped server runs as you, with the files and
  network you have. keepgate decides which tool calls reach it; it does not
  stop a server doing something on its own. Use an OS sandbox or container
  for that.
- **Path checks are lexical.** They never touch the filesystem, so a
  symbolic link inside an allowed directory that points outside it passes.
  They cannot know what a server does with `~`, `$HOME`, `%2e%2e` or
  a case-insensitive filesystem beyond the rules the code documents.
- **URL checks are lexical too.** keepgate does not resolve names or make
  requests, so an allowed hostname that resolves to an internal address
  (DNS rebinding), and a redirect from an allowed host to anywhere else,
  pass. It is a filter for obvious cases; use an egress proxy or network
  policy for the rest.
- **A schema is not a boundary.** Arguments are checked against the
  `inputSchema` the server itself supplied. A server that wants unsafe
  input accepted writes a permissive schema; policy rules constrain what is
  allowed. A call to a tool the server never listed is not checked.
- **A pin is of a definition, not of behaviour.** Tool pinning notices a
  change to what a server says about a tool. A server that changes what a
  tool does and not a word of its definition is not noticed, and neither
  is a change to a tool's icons or `_meta`, to a resource, a prompt or the
  server's instructions. The first definition seen is trusted unless
  `on_first_seen = "ask"`. Anything that can write the state directory as
  you can approve a change.
- **Rate limits are not a budget.** They count calls in one keepgate
  process, in memory, starting full at each start. They do not count cost,
  concurrency or repeats, and they are not a defence against a server
  that does expensive things on its own.
- **`--observe` protects nothing.** It is for writing a policy, and
  forwards everything while it is on.
- **`keepgate init` reads names.** The starter policy allows tools whose
  names say they only read. A server can name a tool `read_file` and have
  it do anything; the file is a draft for a person to read.
- **The audit log is tamper-evident, not tamper-proof.** Anyone who can write
  the file and read the signing key can rewrite history. Truncating the tail
  is undetectable without an anchor (the head hash from `keepgate audit
  verify`, stored somewhere the gateway's user cannot write). Records after
  the last checkpoint are not vouched for by it. The signing key sits next to
  the log by default.
- **The client, the operating system and the human are trusted.** keepgate
  does not defend against a compromised client, a malicious local user with
  your privileges, or a user who approves everything.
- **Not audited.** It has property tests and conformance tests but has not
  had an outside security review, and has not been run in production.

## Design decisions: pins, limits, observe

Where the specification left a choice open, the simplest design that fails
in the safe direction was taken. These are the choices, so that a reviewer
can disagree with them.

- **First sight is trusted by default** (`on_first_seen = "trust"`). In
  wrap mode a person has just put this server in their client's
  configuration; withholding every tool until a second command is run
  would teach people to approve whole catalogs unread. `keepgate init` pins
  at the moment it shows the catalog, and `"ask"` is there for those who
  want it.
- **First-sight trust ends with the first listing.** It covers the pages
  of the listing in which the server was first seen and nothing after: a
  tool offered later in the same session, in another listing, under a
  cursor the server did not hand out, or in answer to keepgate's own
  listing, is new and waits for a person. A server keepgate has no pins
  for is not pinned from its own announcement at all.
- **One name, one definition.** A listing that offers a name twice with
  different definitions gets neither approved, so a changed definition
  cannot ride in beside the approved one.
- **A definition the scanner withholds is never pinned.** Otherwise the
  first sight of a poisoned description would make it the approved one,
  and the clean description that followed would be the "change".
- **A changed tool is hidden, not served from the old definition.** The
  pin file keeps the approved definition, but keepgate does not show the
  client a definition the server no longer offers: the schema would not be
  the one the server checks against.
- **Approval is a separate act.** Allowing one call in an approval dialog
  (`on_change = "ask"`) does not accept the new definition, and an answer
  remembered from before the change is not honoured. Only `keepgate pins
  approve` moves a pin, and `--hash` ties it to what was read.
- **`tools/list_changed` is passed on at once, and checked by keepgate
  itself.** Holding the notification until the server answered a listing
  would let a server that never answers hold it for ever. keepgate asks for
  the tools on its own account instead, so the check does not depend on the
  client, and bounds how many such requests can be outstanding.
- **The pin file is read again before it is trusted or changed**, under a
  lock, and `keepgate run` does not start if it cannot be read or written.
  A damaged file is an error, never an empty store: an empty store would
  turn the next listing into a first sight.
- **A request under an id in use is refused, not renumbered.** An answer
  is matched to its request by id, so two requests in flight under one id
  let the answer to a mediated request be taken for the answer to another.
  Both protocol revisions forbid the reuse, so the second request gets
  `-32600`. Giving the server ids of keepgate's own would also have closed
  this, at the price of rewriting every forwarded request and every
  cancellation that names one. `1` and `"1"` are one id, because the SDK's
  client matches them as one. A cancelled request keeps its id until the
  late answer has come and been dropped; only the last 1024 cancellations
  are remembered, so that a server which never answers cannot make the
  table grow for a whole session.
- **A sampling prompt or an elicitation that scans as an injection is
  refused, whatever `results` says to do with a result.** A marker turns
  a tool result into data a model is told not to act on. A sampling
  prompt is instructions by its nature, and an elicitation is read by a
  person, so there is nothing a marker could mean in either.
- **Member names are scanned and never rewritten for injection.** A secret
  in a name is replaced, since the placeholder is still a name. A name
  inside a marker would not be the name the client's schema expects, so a
  result whose member names read as instructions is withheld.
- **A rate refusal is a tool result, not a JSON-RPC error.** It is marked
  `isError`, like every other refusal, so the model reads the wait and
  backs off; clients show JSON-RPC errors to models inconsistently.
- **Every limit that applies must be satisfied, and a refused call takes
  no token**, so adding a limit can only restrict, and a caller that is
  being refused does not push its own wait further out.
- **A call is counted once.** The retry that carries a sealed approval is
  the call that was counted when it was asked about; a call the policy
  denies is not counted at all.
- **A result is capped before it is scanned.** What is delivered is what
  was scanned. Only content can be cut, so a result that cannot be cut, or
  that is still over the cap once its content has been, is refused.
- **A wildcard pointer is "any" where a match restricts and "every" where
  it permits**, the direction an unclear value already resolves in. The
  alternative, "any" everywhere, would let one good element of a list earn
  an allow for the rest. For the same reason an element that lacks the
  member counts against a permission: a step with no `type` is not a step
  of an allowed type.
- **Under `--observe` the mark is inside the hash.** A record written
  while nothing was enforced cannot be passed off later as one that was.
- **`init` uses a server's annotations only to tighten.** `readOnlyHint`
  never allows a tool; `destructiveHint` keeps one out of the allow list.
