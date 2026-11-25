# PRESERVATION.md

**Status: preservation commit — "as found", 2026-10-09 (wave-19 reconstruction-vcs)**

This directory is one of Ponyboy's (Zackary Cameron) lost-project
**reconstructions**, rebuilt 2026-10-07 under MASTER-SCAFFOLD
(memory/2026-10-07.md#L41 — 378 projects scaffolded, 314 reported done).
The reconstruction seed is the technical recovery dossier at
~/workspace/recovery/technical-dev-world-dossier-2026-10-06.md (ledger seq=255),
built after the loss of his phone/laptop/SSDs.

**Epistemic status: RECONSTRUCTION, not the original bytes.**
Nothing here is byte-proven against the lost originals unless stated
otherwise. Do not treat this tree as the original repository.

Preservation placed under version control 2026-10-09 (full-send wave-19,
ledger seq 1404/1412) with NO code modifications — the git history starts
from the tree as found. Build artifacts (`target/`) are excluded via
.gitignore; they can be regenerated with `cargo build`.

---
## Project notes

NOTER — end-to-end-encrypted notes. 12 crates under crates/ as found.

## Files added by preservation

- PRESERVATION.md (this file)
- .gitignore (excludes target/)

---
## Forensic verdict — final scope (NTX-139, recorded 2026-11-25)

**Verdict (forensic FINAL, ledger seq 16426, 2026-11-21): no pre-Oct-7
Noter code exists in any location searched, and the current tree is a
superset of every surviving snapshot.** The PARTIAL report is ledger
seq 16390; the archive extension below is seq 16485, independently
verified at seq 16487.

**This verdict is bounded to the searched set below. It says nothing
about any location not named here.**

Searched locations:

1. **Google Drive, name inventory** — 96,825 rows; 5 noter hits, all
   dated Oct 11–24 (seq 16390).
2. **Google Drive, fullText search** — no pre-Oct-7 Noter code; page-1
   hits were stem noise (noter→note) apart from the 5 known files and
   `lucidota-source.zip` (63 members, 0 noter) (seq 16426).
3. **Oct 12 VM backup tar** (339,373 B, sha256 prefix cc80092a) —
   downloaded and diffed read-only: 0 files missing from the current
   tree (seq 16426).
4. **noter.tar.gz** (88,007 B, sha256 prefix 48ff393e) — same result
   (seq 16426).
5. **TEMP transfer doc** (lucidota-transfer-1 pack, commit 6013941dc,
   70 records, git-blob sha1 verified) — 68 identical, 0 missing
   (seq 16426).
6. **GitHub mfspxz/lucidota-noter** — 23 commits, all Oct 11
   (seq 16390).
7. **Local git history** — earliest commit 0187969, Oct 8 preservation
   (seq 16390).
8. **northernstrike May tree** — zero noter files (seq 16390).
9. **Recovery dossier** (~/workspace/recovery/
   technical-dev-world-dossier-2026-10-06.md) — concept-only, no code
   (seq 16390).
10. **Note-stem archives (W2-3 extension)** — the 112-archive union the
    FINAL named as unsearched was subsequently opened: 26,098 members
    listed, 23,118 content-scanned — no pre-Oct-7 Noter source; the 2
    NOTER-FOUND hits were session-log legal-authority evidence only
    (seq 16485, verified seq 16487).

Scope bound: the original FINAL (seq 16426) explicitly named the
note-stem archives as its unsearched remainder; item 10 closes that
remainder. Beyond the ten locations above, the verdict does not reach:
any store never inventoried, indexed, or opened remains **unknown**,
not negative.
