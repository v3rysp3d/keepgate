#!/usr/bin/env bash
# Run fuzz targets for a fixed time each.
#
#   fuzz/run.sh <seconds> [target ...]
#
# With no target, every target is run, one after another. Seeds are written
# first (fuzz/seed.py). Each target gets the dictionary and the input size
# that suit it. Exits non-zero as soon as a target finds a failing input,
# which is left under fuzz/artifacts/<target>/.
#
# Environment:
#   FUZZ_JOBS       worker processes for each target (default 1)
#   FUZZ_RSS_MB     memory limit for each worker, in MiB (default 2048)
#   FUZZ_SANITIZER  none (default) or address; see fuzz/README.md
#   FUZZ_TOOLCHAIN  the toolchain to use (default nightly)

set -euo pipefail

seconds="${1:?usage: fuzz/run.sh <seconds> [target ...]}"
shift
cd "$(dirname "$0")/.."

jobs="${FUZZ_JOBS:-1}"
rss="${FUZZ_RSS_MB:-2048}"
sanitizer="${FUZZ_SANITIZER:-none}"
toolchain="${FUZZ_TOOLCHAIN:-nightly}"
# cargo-fuzz builds for the target it was itself built for unless told
# otherwise, and a prebuilt cargo-fuzz (as CI installs) is a musl build.
host="$(rustc "+$toolchain" -vV | sed -n 's/^host: //p')"

python3 fuzz/seed.py >/dev/null

if [ "$#" -eq 0 ]; then
    # shellcheck disable=SC2046
    set -- $(cargo "+$toolchain" fuzz list)
fi

for target in "$@"; do
    case "$target" in
        normalize | injection | secrets) dict=text max_len=4096 ;;
        policy_toml) dict=toml max_len=4096 ;;
        relay_wire) dict=json max_len=8192 ;;
        # Two bytes a move: a session of a few hundred is long enough.
        relay_ids) dict=json max_len=512 ;;
        *) dict=json max_len=4096 ;;
    esac
    workers=()
    if [ "$jobs" -gt 1 ]; then
        workers=("-fork=$jobs")
    fi
    echo "== $target: ${seconds}s, $jobs worker(s), sanitizer $sanitizer"
    cargo "+$toolchain" fuzz run --sanitizer "$sanitizer" --target "$host" "$target" -- \
        -max_total_time="$seconds" \
        -max_len="$max_len" \
        -timeout=30 \
        -rss_limit_mb="$rss" \
        -dict="fuzz/dict/$dict.dict" \
        -print_final_stats=1 \
        "${workers[@]}"
done
