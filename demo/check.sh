#!/usr/bin/env bash
# Run every demo scenario and compare the output with demo/transcript.txt.
#   demo/check.sh            compare; exit 1 and show the difference if it changed
#   demo/check.sh --update   rewrite the transcript
set -eu
cd "$(dirname "$0")/.."
out="$(mktemp)"
trap 'rm -f "$out"' EXIT
NO_COLOR=1 demo/run.sh --color never > "$out"
if [ "${1:-}" = "--update" ]; then
  cp "$out" demo/transcript.txt
  echo "demo/transcript.txt updated"
  exit 0
fi
# Nothing in the output is a time or a hash, but if one ever is, mask it here.
mask() { sed -E 's/[0-9a-f]{40,}/<hash>/g; s/[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z/<time>/g' "$1"; }
if ! diff -u <(mask demo/transcript.txt) <(mask "$out"); then
  echo "demo/transcript.txt is out of date: run demo/check.sh --update and review the change" >&2
  exit 1
fi
echo "demo transcript matches"
