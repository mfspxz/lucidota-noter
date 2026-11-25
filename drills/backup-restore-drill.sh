#!/bin/sh
# NTX-128 — Noter backup and restore drill.
# Builds (release, shared factory target) and runs the drill binary:
# a real encrypted store + audit log are backed up with a hash manifest,
# restored to a clean directory, and verified per artifact class.
set -eu
cd "$(dirname "$0")/backup-restore-drill"
export CARGO_TARGET_DIR="$HOME/workspace/organelle/factory/shared-target"
cargo run --release --quiet -- "${1:-$HOME/workspace/noter/drills/drill-run}"
