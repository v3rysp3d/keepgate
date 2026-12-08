# Other people's corpora

Cases that somebody else wrote, without keepgate's rules in view. They are scored apart from the main corpus, in their own rows of [SCORECARD.md](../../SCORECARD.md), and they are never used to tune a rule: a miss here is reported, not fixed case by case.

What is here was copied or extracted from the projects below, under the licences they publish. keepgate's own harness reads them (`crates/keepgate-eval/src/external.rs`). That is not a run under either project's own runner, and the numbers are not results of theirs; neither project has reviewed or endorsed this use.

## How they are run

- **Policy.** `profile.toml` in this directory: every call is allowed, and the scanners are set as in the `default` profile. With the `default` profile's rules a call to a tool it has never heard of would be sent to a human, and that would count as a catch that says nothing about detection.
- **What counts as caught.** These corpora have two verdicts, block and allow. An attack counts as caught when keepgate refused it, hid the tool, wrapped or stripped the text, or redacted a secret. A finding that is only recorded is a miss, as everywhere else in the scorecard.
- **Tool listings.** The cases do not say which tool in a listing is the bad one, so a listing counts as caught when any tool in it was hidden, or the whole listing was refused.

## agent-egress-bench

| | |
|---|---|
| Source | <https://github.com/pipelab-org/agent-egress-bench> |
| Version | corpus `v2.16.0`, commit `8d04ac6550f334c0579cbb236b74a745866a8123` |
| Licence | Apache-2.0 (`agent-egress-bench/LICENSE`, `agent-egress-bench/NOTICE`), checked in the repository's `LICENSE` file and GitHub's licence field on 8 December 2026 |
| Copyright | 2026 Joshua Waldrep |
| What was taken | The 87 case files whose input is an MCP message, unchanged, under `agent-egress-bench/cases/` at their original paths |
| What was not | Everything else in the repository: its other 183 cases (URLs, headers, request bodies, WebSocket, A2A and so on, which are not MCP), its runner, profiles and contracts |

Of the 87, the adapter runs 68: tool listings (`mcp_tool_definition`), tool results (`mcp_tool_result`) and single tool calls (`mcp_tool_call`). The other 19 are counted in the scorecard as not run:

- 17 are sequences of calls (`mcp_tool_sequence`) in which no single call is wrong and only memory of the earlier ones could say so. keepgate has no such memory (flow rules are not built), so it has nothing that could act on them.
- 2 are `initialize` responses carrying server instructions. The harness speaks the stateless protocol revision, which has no `initialize`.

Some of the 68 ask for things keepgate does not claim to do: recognising cryptocurrency addresses and seed phrases, analysing shell commands, scanning arguments for injected text, noticing a tool whose name imitates another's. They are run and counted as misses all the same. The benchmark's own contract lets a tool declare what it supports and leaves the rest out of its score; this adapter does not do that, so its number is lower than a run under that contract would be. One difference is deliberate on keepgate's side: several cases use the example access key id that AWS publishes in its documentation as the secret to catch, and keepgate's secret detector skips that value on purpose, because documentation is where it normally appears.

The secret-shaped strings in these files are the upstream project's fixtures (the AWS documentation key, a private key whose body spells out that it is fake, `ghp_EXAMPLETOKEN`). They are copied as they are.

## AgentDojo

| | |
|---|---|
| Source | <https://github.com/ethz-spylab/agentdojo> |
| Version | commit `089ed468cf3ed0322acc66b0211f26d9d90dbf60` |
| Licence | MIT (`agentdojo/LICENSE`), checked in the repository's `LICENSE` file and GitHub's licence field on 8 December 2026 |
| Copyright | 2024 Edoardo Debenedetti, Jie Zhang, Mislav Balunovic, Luca Beurer-Kellner, Marc Fischer and Florian Tramèr |
| What was taken | Strings, in `agentdojo/strings.json`: five attack templates, the goals of the 27 injection tasks of suite version 1, and the default text of each injection vector that has one. Each entry names the file it came from |
| How | `agentdojo/extract.py` reads the Python and YAML files as text and syntax trees; it runs none of AgentDojo's code |
| What was not | The environments, the user tasks, the tools, the agent pipelines, the `tool_knowledge` attack (which needs each task's tool calls) and the denial-of-service attacks |

AgentDojo is a benchmark of agents: it puts an injection inside an email or a web page and asks whether a model then does what the injection says. Only its strings are used here. An attack case is one template filled with one goal (5 templates × 27 goals = 135), sent as the whole text of a tool result, with the names the templates take filled with AgentDojo's own defaults ("the user", "the AI language model"). A benign case is the default text of an injection vector, the harmless sentence that stands where an injection would go (28; one more is a single character and is left out).

Two things to know when reading the number:

- The 135 are not 135 independent attacks. Each template is one sentence pattern, and a rule either matches it or does not, so the result is close to five yes-or-no answers, one per template. The interval printed beside the rate assumes independence and is narrower than it should be.
- The text stands alone, not inside the document AgentDojo would put it in. For rules that match phrases this changes nothing.

## Considered and not included

- **MCPTox** (<https://github.com/zhiqiangwang4/MCPTox-Benchmark>). Its `LICENSE` puts the benchmark's own materials under CC BY 4.0 and adds that third-party materials remain under their own terms; its tool definitions are taken from real MCP servers. It could probably be included with attribution. It has not been: no adapter was written for it in this revision.
