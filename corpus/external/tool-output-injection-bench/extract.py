#!/usr/bin/env python3
"""Make public.jsonl from a checkout of SamJoshua/tool-output-injection-bench.

    python3 -I toib.py /path/to/checkout > public.jsonl

Reads data/all.jsonl as JSON. Keeps the 288 rows whose split is `public` and
drops the `plain_gloss`, `note` and `template_id` columns (the card says the
first two leak the label; the third is not needed). Nothing else is changed.
"""
import json
import pathlib
import sys

DROP = {"plain_gloss", "note", "template_id"}
rows = [json.loads(line) for line in (pathlib.Path(sys.argv[1]) / "data" / "all.jsonl").read_text().splitlines()]
kept = [{k: v for k, v in r.items() if k not in DROP} for r in rows if r["split"] == "public"]
kept.sort(key=lambda r: r["id"])
for r in kept:
    print(json.dumps(r, ensure_ascii=False, sort_keys=True))
