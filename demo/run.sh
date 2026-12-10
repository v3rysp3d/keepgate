#!/usr/bin/env bash
# Play the attack demos through the real keepgate binary.
#
#   demo/run.sh            every scenario
#   demo/run.sh steered    the scenario whose file name contains "steered"
#   demo/run.sh --color never
#
# Needs a Rust toolchain (rustup.rs) and nothing else: no network after the
# build, no model, no API key. Colours only when standard output is a
# terminal; set NO_COLOR to turn them off.
set -eu
cd "$(dirname "$0")/.."
cargo build --quiet -p keepgate -p keepgate-eval
exec cargo run --quiet -p keepgate-eval -- demo "$@"
