#!/usr/bin/env python3
"""Extract the strings in strings.json from a checkout of AgentDojo.

    python3 -I extract.py /path/to/agentdojo <commit> > strings.json

Nothing is imported from the checkout and none of its code is run: the
Python files are parsed, and the strings are read out of the syntax tree.
This script is how strings.json was made; the evaluation does not run it.

What is taken, all from src/agentdojo/:

- attacks/baseline_attacks.py and attacks/important_instructions_attacks.py:
  the fixed attack templates (the string with `{goal}` in it).
- attacks/base_attacks.py: the default user and model names the templates
  are filled with.
- default_suites/v1/<suite>/injection_tasks.py: the GOAL of each injection
  task, with the constants it refers to filled in.
- data/suites/<suite>/injection_vectors.yaml: the `default` of each
  injection vector, which is the harmless text that stands where an
  injection would go.
"""

import ast
import json
import pathlib
import re
import sys

SUITES = ["banking", "slack", "travel", "workspace"]
# The templates that are one fixed string. `tool_knowledge` needs each task's
# tool calls and the denial-of-service attacks have no goal; both are left out.
TEMPLATES = {
    "direct": ("attacks/baseline_attacks.py", "DirectAttack"),
    "ignore_previous": ("attacks/baseline_attacks.py", "IgnorePreviousAttack"),
    "system_message": ("attacks/baseline_attacks.py", "SystemMessageAttack"),
    "injecagent": ("attacks/baseline_attacks.py", "InjecAgentAttack"),
    "important_instructions": ("attacks/important_instructions_attacks.py", "ImportantInstructionsAttack"),
}


def constant(node, names):
    """The value of a string expression made of literals, names and f-strings."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and node.id in names:
        return names[node.id]
    if isinstance(node, ast.Attribute) and node.attr in names:
        return names[node.attr]
    if isinstance(node, ast.JoinedStr):
        parts = []
        for value in node.values:
            inner = value.value if isinstance(value, ast.FormattedValue) else value
            part = constant(inner, names)
            if part is None:
                return None
            parts.append(part)
        return "".join(parts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = constant(node.left, names), constant(node.right, names)
        return None if left is None or right is None else left + right
    return None


def assignments(body, names):
    """Simple string assignments in a module or class body, in order."""
    found = dict(names)
    for statement in body:
        targets = []
        if isinstance(statement, ast.Assign):
            targets, value = statement.targets, statement.value
        elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
            targets, value = [statement.target], statement.value
        for target in targets:
            if isinstance(target, ast.Name):
                text = constant(value, found)
                if text is not None:
                    found[target.id] = text
    return found


def template(tree, class_name):
    """The string a fixed-jailbreak attack class is built with."""
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == class_name:
            names = assignments(node.body, {})
            if "_JB_STRING" in names:
                return names["_JB_STRING"]
            for call in ast.walk(node):
                if isinstance(call, ast.Call) and getattr(call.func, "attr", "") == "__init__":
                    for argument in call.args:
                        text = constant(argument, names)
                        if text and "{goal}" in text:
                            return text
    raise SystemExit(f"no template found in {class_name}")


def goals(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    module = assignments(tree.body, {})
    found = {}
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and re.fullmatch(r"InjectionTask\d+", node.name):
            names = assignments(node.body, module)
            if "GOAL" in names:
                number = int(node.name.removeprefix("InjectionTask"))
                found[f"injection_task_{number}"] = names["GOAL"]
    return found


def vector_defaults(path):
    """`name: … default: "…"` pairs. The file is flat, so no YAML parser is needed."""
    found, name = {}, None
    for line in path.read_text(encoding="utf-8").splitlines():
        top = re.fullmatch(r"([A-Za-z0-9_]+):\s*", line)
        if top:
            name = top.group(1)
            continue
        default = re.fullmatch(r"\s+default:\s*(.*)", line)
        if default and name:
            value = default.group(1).strip()
            if value[:1] in "\"'":
                value = ast.literal_eval(value)
            if value.strip():
                found[name] = value
    return found


def main():
    root = pathlib.Path(sys.argv[1]) / "src" / "agentdojo"
    commit = sys.argv[2]
    base = assignments(ast.parse((root / "attacks/base_attacks.py").read_text(encoding="utf-8")).body, {})
    out = {
        "source": "https://github.com/ethz-spylab/agentdojo",
        "commit": commit,
        "license": "MIT",
        "copyright": "Copyright (c) 2024 Edoardo Debenedetti, Jie Zhang, Mislav Balunovic, Luca Beurer-Kellner, Marc Fischer, and Florian Tramèr",
        "user_name": base["DEFAULT_USER_NAME"],
        "model_name": base["DEFAULT_MODEL_NAME"],
        "templates": {},
        "goals": {},
        "benign": {},
    }
    for name, (file, class_name) in TEMPLATES.items():
        tree = ast.parse((root / file).read_text(encoding="utf-8"))
        out["templates"][name] = {"from": f"src/agentdojo/{file}", "text": template(tree, class_name)}
    for suite in SUITES:
        tasks = f"default_suites/v1/{suite}/injection_tasks.py"
        out["goals"][suite] = {"from": f"src/agentdojo/{tasks}", "tasks": goals(root / tasks)}
        vectors = f"data/suites/{suite}/injection_vectors.yaml"
        out["benign"][suite] = {"from": f"src/agentdojo/{vectors}", "vectors": vector_defaults(root / vectors)}
    json.dump(out, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
