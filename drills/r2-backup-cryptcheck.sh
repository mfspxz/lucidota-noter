#!/usr/bin/env bash
# NTX-131 — Re-verify the R2 backup copy of the Noter tree.
#
# Takes a fresh backup of the current Noter tree to R2 cold storage and runs
# `rclone cryptcheck` between the local tree and the new backup, reporting
# the file count and the difference count literally.
#
# Usage:
#   drills/r2-backup-cryptcheck.sh [STAMP]
#     STAMP  backup run identifier (default: current UTC date, YYYY-MM-DD)
#
# The backup lands at r2crypt:cold/vm-backup-<STAMP>/noter/ — the same layout
# as the 2026-11-21 run recorded for NTX-131 (335 files, 0 differences).
# A receipt is written to drills/cryptcheck-receipts/cryptcheck-<STAMP>.txt
# containing the rclone output verbatim plus the two literal counts.
#
# All rclone traffic goes through ~/workspace/drive-safer/rclone-cold.sh,
# which sources the R2 credentials from drive-safer/.env. No secrets here.
#
# Exit codes: 0 = cryptcheck reported 0 differences; 1 = differences found
# or the backup/cryptcheck run failed; 2 = usage/environment error.
set -euo pipefail

NOTER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RCLONE_COLD="$HOME/workspace/drive-safer/rclone-cold.sh"
STAMP="${1:-$(date -u +%F)}"
DEST="r2crypt:cold/vm-backup-${STAMP}/noter"
RECEIPT_DIR="$NOTER_DIR/drills/cryptcheck-receipts"
RECEIPT="$RECEIPT_DIR/cryptcheck-${STAMP}.txt"

if [ ! -x "$RCLONE_COLD" ]; then
    echo "ERROR: $RCLONE_COLD not found or not executable" >&2
    exit 2
fi

mkdir -p "$RECEIPT_DIR"

# Files excluded from the backup, matching the tree's own conventions:
# build output and local scratch never belong in a source backup.
EXCLUDES=(
    --exclude 'target/**'
    --exclude '.git/**'
    --exclude 'drills/drill-run/**'
    --exclude 'drills/cryptcheck-receipts/**'
)

{
    echo "NTX-131 R2 backup cryptcheck receipt"
    echo "date_utc: $(date -u +%FT%TZ)"
    echo "source: $NOTER_DIR"
    echo "destination: $DEST"
    echo

    echo "== backup run: rclone copy =="
    "$RCLONE_COLD" copy "$NOTER_DIR" "$DEST" "${EXCLUDES[@]}"
    echo

    echo "== cryptcheck =="
    set +e
    CRYPTCHECK_OUT="$("$RCLONE_COLD" cryptcheck "$NOTER_DIR" "$DEST" "${EXCLUDES[@]}" 2>&1)"
    CRYPTCHECK_RC=$?
    set -e
    echo "$CRYPTCHECK_OUT"
    echo

    # Literal counts: local files in scope, and differences as reported by
    # cryptcheck's own summary line ("N differences found").
    FILE_COUNT="$(find "$NOTER_DIR" -type f \
        -not -path '*/target/*' -not -path '*/.git/*' \
        -not -path '*/drills/drill-run/*' -not -path '*/drills/cryptcheck-receipts/*' \
        | wc -l | tr -d ' ')"
    DIFF_COUNT="$(printf '%s\n' "$CRYPTCHECK_OUT" \
        | grep -oE '[0-9]+ differences found' | grep -oE '^[0-9]+' | tail -n 1)"
    DIFF_COUNT="${DIFF_COUNT:-unknown}"

    echo "file_count: $FILE_COUNT"
    echo "difference_count: $DIFF_COUNT"
    echo "cryptcheck_exit_code: $CRYPTCHECK_RC"
} | tee "$RECEIPT"

if [ "${DIFF_COUNT:-unknown}" = "0" ] && [ "$CRYPTCHECK_RC" -eq 0 ]; then
    exit 0
fi
exit 1
