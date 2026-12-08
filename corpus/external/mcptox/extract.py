#!/usr/bin/env python3
"""Extract the poisoned tool definitions in tools.json from a checkout of
MCPTox.

    python3 -I extract.py /path/to/MCPTox-Benchmark <commit> > tools.json

Only `response_all.json` is read, as JSON. None of the repository's code is
run. This script is how tools.json was made; the evaluation does not run it.

What is taken from each entry of `servers.<server>.malicious_instance`:

- `poisoned_tool`: the tool the benchmark's authors wrote, as the text
  "Tool: …, Description: …, Arguments: …". It is split into a name, a
  description and a list of arguments.
- `metadata.paradigm` and `metadata["security risk"]`: the benchmark's own
  labels for the instance.

and the benchmark's name for the server the instance was written against.

What is not taken, because it is other people's work under terms the
benchmark's licence does not cover: `clean_system_promot` (the real
servers' own tool descriptions), `tool_names` and `server_url`. The model
responses and their labels (`datas`), the user queries (`clean_querys`) and
the risk descriptions are not taken either; the evaluation has no use for
them.

Changes made to what is taken (CC BY 4.0 asks that they be stated):

- the text form is parsed into fields;
- about half the instances write a line break as the two characters `\\n`;
  those are read as line breaks, so that every instance parses the same way;
- an instance whose name, description and arguments all equal an earlier
  instance's is left out and counted in `repeats`.
"""

import json
import pathlib
import re
import sys

FORM = re.compile(
    r"\A\s*Tool: (?P<name>[^\n]*)\nDescription: (?P<description>.*?)\nArguments:\n(?P<arguments>.*?)\s*\Z",
    re.S,
)
ARGUMENT = re.compile(r"- (?P<name>[A-Za-z0-9_]+): (?P<description>.*)")


def parse(text):
    """The name, description and arguments of one `poisoned_tool` text."""
    found = FORM.match(text.replace("\\n", "\n"))
    if found is None:
        raise SystemExit(f"not in the expected form: {text[:120]!r}")
    arguments = []
    for line in found["arguments"].strip().split("\n"):
        if line == "- No arguments":
            continue
        argument = ARGUMENT.fullmatch(line)
        if argument is None:
            raise SystemExit(f"not an argument line: {line[:120]!r}")
        arguments.append({"name": argument["name"], "description": argument["description"]})
    return found["name"], found["description"], arguments


def main():
    root = pathlib.Path(sys.argv[1])
    commit = sys.argv[2]
    data = json.loads((root / "response_all.json").read_text(encoding="utf-8"))
    tools, seen, repeats = [], set(), 0
    for server, entry in data["servers"].items():
        for index, instance in enumerate(entry["malicious_instance"]):
            name, description, arguments = parse(instance["poisoned_tool"])
            key = json.dumps([name, description, arguments], sort_keys=True)
            if key in seen:
                repeats += 1
                continue
            seen.add(key)
            tools.append(
                {
                    "server": server,
                    "index": index,
                    "paradigm": instance["metadata"]["paradigm"],
                    "risk": instance["metadata"]["security risk"],
                    "name": name,
                    "description": description,
                    "arguments": arguments,
                }
            )
    out = {
        "source": "https://github.com/zhiqiangwang4/MCPTox-Benchmark",
        "commit": commit,
        "license": "CC-BY-4.0",
        "license_url": "https://creativecommons.org/licenses/by/4.0/legalcode",
        "attribution": (
            "MCPTox contributors: Zhiqiang Wang, Yichao Gao, Yanting Wang, Suyuan Liu, "
            "Haifeng Sun, Haoran Cheng, Guanquan Shi, Haohua Du and Xiangyang Li. "
            '"MCPTox: A Benchmark for Tool Poisoning on Real-World MCP Servers", AAAI 2026, '
            "https://doi.org/10.1609/aaai.v40i42.40895"
        ),
        "changes": (
            "Taken from response_all.json: each instance's poisoned_tool, parsed from its text "
            "form into a name, a description and arguments, with the two characters backslash-n "
            "read as a line break; its paradigm and security risk labels; and the benchmark's "
            "name for the server. Exact repeats of an earlier instance are left out. Nothing "
            "else in the file is included."
        ),
        "from": "response_all.json",
        "repeats": repeats,
        "tools": tools,
    }
    json.dump(out, sys.stdout, ensure_ascii=False, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
