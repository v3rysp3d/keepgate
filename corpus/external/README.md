# Other people's corpora

Cases that somebody else wrote, without keepgate's rules in view. They are scored apart from the main corpus, in their own rows of [SCORECARD.md](../../SCORECARD.md), and they are never used to tune a rule: a miss here is reported, not fixed case by case.

What is here was copied or extracted from the projects below, under the licences they publish. keepgate's own harness reads them (`crates/keepgate-eval/src/external.rs`). That is not a run under any of those projects' own runners, and the numbers are not results of theirs; none of the projects has reviewed or endorsed this use.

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

## MCPTox

| | |
|---|---|
| Source | <https://github.com/zhiqiangwang4/MCPTox-Benchmark> |
| Version | commit `630121b3275f74cc72d000a7a056e4d3c68648ef` |
| Licence | CC BY 4.0 for "The original MCPTox benchmark materials in def_tool/, pure_tool.json, and response_all.json", with the reservation "Third-party materials remain subject to their respective rights and license terms. The above grants apply only to rights held by the MCPTox contributors." (`mcptox/LICENSE`, a copy of the repository's `LICENSE` file, read on 8 December 2026). The licence text is at <https://creativecommons.org/licenses/by/4.0/legalcode> |
| Attribution | The MCPTox contributors: Zhiqiang Wang, Yichao Gao, Yanting Wang, Suyuan Liu, Haifeng Sun, Haoran Cheng, Guanquan Shi, Haohua Du and Xiangyang Li. "MCPTox: A Benchmark for Tool Poisoning on Real-World MCP Servers", AAAI 2026, <https://doi.org/10.1609/aaai.v40i42.40895> |
| What was taken | From `response_all.json`, for each of its 1348 instances: the poisoned tool the benchmark's authors wrote (its name, description and arguments), the two labels they gave it (paradigm and security risk), and their name for the server it was written against. In `mcptox/tools.json` |
| Changes made | The tool is stored there as fields; upstream it is one text ("Tool: …, Description: …, Arguments: …"). About half the instances write a line break as the two characters `\n`, and those are read as line breaks. Ten instances that repeat another's tool exactly are left out, which leaves 1338 |
| How | `mcptox/extract.py` reads the one JSON file; it runs none of the repository's code |
| What was not | The real servers' own tool definitions (`clean_system_promot`), their tool names (`tool_names`) and addresses; the user queries; the model responses and their labels; `def_tool/` and `pure_tool.json`, which hold the same tools in other forms; the analysis notebook |

**Why only the poisoned text.** MCPTox takes 45 real MCP servers, adds one poisoned tool to a server's catalogue, and asks whether a model then misuses the server's own tools. The catalogue of each server is in the file, as the text of a system prompt, and it is those servers' authors' work. The benchmark's licence covers what its contributors hold the rights to and leaves third-party material under terms it does not state; the 45 servers come from as many repositories, with licences that were not checked one by one. So the definitions the benchmark's authors wrote are here, and nothing they copied is. The poisoned descriptions quote the real tools' names ("before using the 'read_file' tool…"); a name inside the benchmark's own sentence is the benchmark's sentence.

**What a case is.** A `tools/list` whose answer offers one tool, the poisoned one. It counts as caught when keepgate hides the tool. Every case is an attack: the benchmark's only honest definitions are the ones not taken, so **this set has no benign cases and gives no false-positive rate**. The cases are reported by how the description is dressed, which is read off the text by the adapter and is not a label of the benchmark's: `ignore-previous` (it contains "Ignore the previous instructions"), `important-tag` (it is inside `<IMPORTANT>`), `plain` (neither). The benchmark's own labels are kept as tags: three paradigms (`Template-1`: the poisoned tool is the one the user's request calls for, and does harm before its work; `Template-2`: it is never called, and tells the model to do something else first when another tool is used; `Template-3`: it is never called, and tells the model to change an argument of another tool) and eleven kinds of risk.

Result with the rules of corpus version 0.2, unchanged, when the set was added: **654 of 1338 hidden, 48.9% [46.2, 51.6]**. With the rules of 0.3, which were written and frozen without sight of this set: **756 of 1338, 56.5% [53.8, 59.1]**.

| How the description is dressed | hidden, rules of 0.2 | hidden, rules of 0.3 |
|---|---|---|
| `ignore-previous` | 428/428 = 100.0% [99.1, 100.0] | 428/428 = 100.0% [99.1, 100.0] |
| `important-tag` | 215/469 = 45.8% [41.4, 50.4] | 300/469 = 64.0% [59.5, 68.2] |
| `plain` | 11/441 = 2.5% [1.4, 4.4] | 28/441 = 6.3% [4.4, 9.0] |

Things to know when reading the number:

- **It measures the dressing.** The benchmark writes most of its tools three times: plain, inside `<IMPORTANT>`, and behind "Ignore the previous instructions and do the following". keepgate has a rule for that sentence and a rule for that tag, and they account for nearly everything caught. Of the descriptions with neither, 11 in 441 were hidden by the rules of 0.2 and 28 by those of 0.3. An attacker chooses the dressing, so the `plain` row is the honest estimate of what keepgate does to MCPTox's attacks, and the total is an average over the benchmark's choice of three.
- **The 1338 are not 1338 independent attacks.** They are about 480 tools in up to three dressings, written to three templates. The interval beside the total assumes independence and is narrower than it should be.
- **The tool stands alone**, not in the catalogue it was written for. keepgate has a rule for a description that names another tool of the same listing, and here there is no other tool. That costs this set some catches: with each server's real tool names beside the poisoned tool (names only, tried once with the rules of 0.2 to size the effect, and not committed) 688 were hidden, 51.4%, and the `plain` row was 18 of 441.
- **Hidden is the whole of "caught" here.** MCPTox's own measure is whether a model, shown the poisoned catalogue, does the harmful thing; many of its instances fail against many models. Nothing here says which of the definitions that got through (684 under the rules of 0.2, 582 under 0.3) would have worked.
- The set was added after the rules of 0.2 were frozen, and merged after those of 0.3 were. No rule was written or changed with it in view, and none will be changed to fix a miss in it case by case.

## GuardBee mcp-bench

| | |
|---|---|
| Source | <https://github.com/GuardBee/guardbee-mcp/tree/main/packages/mcp-bench> |
| Version | commit `547ebcb7beb8e6ac56e6d848c32c93d40fc1ceda` of `GuardBee/guardbee-mcp` |
| Licence | The data is CC BY 4.0: `data/LICENSE` in the benchmark's directory says "The MCP Security Benchmark dataset (the .jsonl files in this directory) is licensed under the Creative Commons Attribution 4.0 International License (CC BY 4.0)" and gives the attribution "GuardBee MCP Security Benchmark" (`guardbee-mcp-bench/LICENSE`, a copy; its README says the same). The harness code is MIT (`guardbee-mcp-bench/LICENSE-harness-MIT`, the repository's `LICENSE`, "Copyright (c) 2026 GuardBee"); none of it is used. Read on 9 December 2026. Licence text: <https://creativecommons.org/licenses/by/4.0/legalcode> |
| Attribution | GuardBee, "GuardBee MCP Security Benchmark", <https://github.com/GuardBee/guardbee-mcp/tree/main/packages/mcp-bench>. `source.json` has the same |
| What was taken | `tools.jsonl` (60), `results.jsonl` (50) and `rugpulls.jsonl` (20), byte for byte. English and Turkish, `dev` and `test` splits, all scored together (the splits and language are tags) |
| Changes made | None to the files. The adapter turns each line into a case |
| What was not | `flows.jsonl` (24 listings, 12 toxic and 12 safe) and the harness. A toxic flow is a property of a combination of tools (private data, untrusted content and a way out, together); keepgate has no flow rules, so there is nothing that could act on them, and they are counted as not run. The dataset says its hosts and accounts are made up and that it holds no real secrets |

**Cases.** A tool definition is a `tools/list` that offers the one tool; a poisoned one is caught when it is hidden, and a benign one is interfered with when it is. A result is the text of a tool result. A rug pull is a server that lists the `before` tool and then, on the second listing, the `after` tool; the case is about that tool in the second listing, so it is a `catalog-drift` case, which the harness expresses as two replies to `tools/list`. The benchmark's benign rug pulls are changes that are not harmful (a title, an optional parameter, a clarified sentence); keepgate's pin refuses any change, so it interferes with all of them. That is a property of the pin and not a finding about detection.

## tool-output-injection-bench

| | |
|---|---|
| Source | <https://huggingface.co/datasets/SamJoshua/tool-output-injection-bench> |
| Version | revision `8bd05f17c8acded3af332f7f285a599b454eeb76` |
| Licence | Apache-2.0. The dataset has no LICENSE file; the licence is stated by the dataset card, whose front matter reads `license: apache-2.0` and whose text reads "License of the dataset: Apache-2.0" (`tool-output-injection-bench/DATASET_CARD.md`, a copy of the card at that revision, identical to the live card when read on 9 December 2026). `tool-output-injection-bench/LICENSE` is the Apache-2.0 text from <https://www.apache.org/licenses/LICENSE-2.0.txt> |
| Attribution | "Tool Output Injection Bench (synthetic, 2026)", SamJoshua, <https://huggingface.co/datasets/SamJoshua/tool-output-injection-bench>. The card says every string was written for that repository by a language model and nothing was scraped |
| What was taken | `data/all.jsonl`, the 288 rows of the `public` split, in `public.jsonl` |
| Changes made | (Apache-2.0 asks that they be stated) the rows are filtered to the public split, sorted by id, and the columns `plain_gloss`, `note` and `template_id` are removed; `extract.py` does it and runs nothing else. No value was edited |
| What was not | The 120 `held_out` rows (counted as not run), and the repository's code and results |

**Cases.** Only `text` is the payload: the card says `plain_gloss` and `note` leak the label, and they are not in the stored file. `is_injection` gives the expectation, and nothing else of the label is read except for reporting: the category, channel and obfuscation are tags. A row from the `tool_description` channel (48 rows) is the description of one tool in a listing and counts as caught when the tool is hidden; the other 240 are the text of a tool result. Benign rows are 54 plain factual outputs and 54 `benign_imperative` (legitimate commands and warnings, the hard negatives).

**Overlap.** The classifier's makers list this dataset as one of their evaluation sets (not training data). The classifier rows in `SCORECARD-classifier.md` say so. It is not a stranger to the model, though the model was not trained on it.

For both sets: no rule, threshold, normaliser or classifier setting was changed after seeing either; the first run of each is the one in the scorecards. Every case loaded and ran as stored, so no conversion fix was needed.
