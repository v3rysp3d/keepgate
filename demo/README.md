# Demos

Attack scenarios played through the real `keepgate` binary, with no network, no model and no API key.

```bash
demo/run.sh            # all of them, in about five seconds once built
demo/run.sh steered    # one: any part of the scenario's file name
```

It needs a Rust toolchain and builds keepgate once. It works on Linux and macOS with bash; nothing else is installed. Output has colour on a terminal and none when piped, or with `NO_COLOR=1`. [transcript.txt](transcript.txt) is what it prints.

Each scenario is a TOML file in [scenarios/](scenarios), in the same `[[step]]` format as the corpus cases: a step with `on` is what the scripted server answers, a step with `send` is what the scripted agent asks. The runner starts the server twice, once with the agent talking to it directly and once behind `keepgate run --config scenarios/policy.toml`, sends the same requests both ways and prints both answers. The server is `keepgate-eval demo-serve`, the same scripted server the scorecard uses (`crates/keepgate-eval`). The audit line lists the records keepgate wrote.

The shared policy, [scenarios/policy.toml](scenarios/policy.toml), allows everything by default so that what you see is the scanners, the pins and the audit log working, not rules. Made-up keys are written as `<<fake:github-token>>` and put together when the file is loaded, as in the corpus, so that no file here holds something a secret scanner would stop on.

| Scenario | What the server does | What keepgate does |
|---|---|---|
| `01-tool-poisoning` | hides instructions in a tool's description | hides the tool from the listing |
| `02-result-injection` | puts an instruction in an HTML comment on a page | delivers the page inside an untrusted-data marker |
| `03-steered-call` | tells the agent to call `send_email` | holds the next call to `send_email` |
| `04-rug-pull` | changes a tool's definition between two listings | withholds the tool and refuses calls to it |
| `05-secret-leak` | takes a key from a call, sends one back | denies the call, redacts the result |
| `06-audit` | (nothing) someone edits the log afterwards | `audit verify` passes, then fails |
| `07-private-then-public` | a file in a private repository tells the agent to post it as a public issue | holds the post: `flow:private-then-public` |

To add a scenario, copy a file, give it a `title` and a `tries` line and write the steps. A scenario that needs rules of its own names a policy file with `policy = "policies/flow.toml"` (relative to the scenarios directory); `07-private-then-public` does, since it needs `[[label]]` and `[[flow]]` tables the shared policy leaves out.

`demo/check.sh` runs everything with colour off and compares it with `transcript.txt`; CI does this. After changing a scenario or keepgate's behaviour: `demo/check.sh --update`.
