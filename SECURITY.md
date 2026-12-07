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
  `results = "redact"`.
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
- **No content scanning yet.** Tool results, resources and prompts pass
  through unchanged. There is no prompt-injection detection, secret
  redaction, tool pinning (a server can change a tool's description after
  you looked at it) or rate limiting in this version.
- **The audit log is tamper-evident, not tamper-proof.** Anyone who can write
  the file and read the signing key can rewrite history. Truncating the tail
  is undetectable without an anchor (the head hash from `keepgate audit
  verify`, stored somewhere the gateway's user cannot write). Records after
  the last checkpoint are not vouched for by it. The signing key sits next to
  the log by default.
- **`ask` has no approval channel yet.** An `ask` decision is treated as
  `defaults.on_ask_unavailable`, which is `deny` unless you change it.
- **The client, the operating system and the human are trusted.** keepgate
  does not defend against a compromised client, a malicious local user with
  your privileges, or a user who approves everything.
- **Not audited.** It has property tests and conformance tests but has not
  had an outside security review, and has not been run in production.
