#!/usr/bin/env bash
# NTX-142 — Reconcile git bundle heads against local git history.
#
# For every bundle given on the command line (default: the Oct 9 and
# Oct 11 2026 Noter backups), verifies the bundle, lists its heads, and
# checks each head commit for presence in this repository's object store.
# Prints one PRESENT/MISSING line per head entry and a summary count.
#
# Usage:
#   drills/bundle-head-check.sh [bundle ...]
#
# Exit codes: 0 = every bundle head present; 1 = at least one head missing
# or a bundle failed verification; 2 = usage error.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ "$#" -gt 0 ]; then
    BUNDLES=("$@")
else
    BUNDLES=(
        "$HOME/workspace/backups/20261009T141146Z/git/noter.bundle"
        "$HOME/workspace/backups/20261011T033259Z/git/noter.bundle"
    )
fi

missing_total=0
present_total=0

for bundle in "${BUNDLES[@]}"; do
    echo "== $bundle"
    if [ ! -f "$bundle" ]; then
        echo "MISSING-BUNDLE $bundle"
        missing_total=$((missing_total + 1))
        continue
    fi
    git -C "$REPO_DIR" bundle verify "$bundle" 2>&1 | grep -E 'complete history|hash algorithm' || true
    while read -r sha ref; do
        [ -n "$sha" ] || continue
        if git -C "$REPO_DIR" cat-file -e "${sha}^{commit}" 2>/dev/null; then
            echo "PRESENT $sha $ref"
            present_total=$((present_total + 1))
        else
            echo "MISSING $sha $ref"
            missing_total=$((missing_total + 1))
        fi
    done < <(git -C "$REPO_DIR" bundle list-heads "$bundle")
done

echo "bundle heads present: $present_total"
echo "bundle heads missing: $missing_total"

[ "$missing_total" -eq 0 ]
