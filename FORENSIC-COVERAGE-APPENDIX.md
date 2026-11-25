# Noter forensic search — coverage statement (provenance appendix, NTX-144)

Recorded 2026-11-25. This appendix reproduces the forensic search
coverage numbers exactly as recorded, each with its ledger reference.
The verdict these numbers support, and its scope bound, live in
PRESERVATION.md ("Forensic verdict — final scope").

| # | Searched set | Coverage numbers | Ledger ref |
|---|---|---|---|
| 1 | Google Drive, name inventory | 96,825 rows; 5 noter hits, all Oct 11–24 | seq 16390 |
| 2 | Google Drive, fullText search | No pre-Oct-7 Noter code; page-1 hits stem-noise except the 5 known files + lucidota-source.zip (63 members, 0 noter) | seq 16426 |
| 3 | Oct 12 VM backup tar | 339,373 B, sha256 prefix cc80092a; read-only diff: 0 files missing from current tree | seq 16426 |
| 4 | noter.tar.gz | 88,007 B, sha256 prefix 48ff393e; read-only diff: 0 files missing | seq 16426 |
| 5 | TEMP transfer doc (lucidota-transfer-1) | commit 6013941dc, 70 records, git-blob sha1 verified: 68 identical, 0 missing | seq 16426 |
| 6 | GitHub mfspxz/lucidota-noter | 23 commits, all Oct 11 | seq 16390 |
| 7 | Local git history | earliest commit 0187969, Oct 8 (preservation) | seq 16390 |
| 8 | northernstrike May tree | zero noter files | seq 16390 |
| 9 | Note-stem archives (W2-3) | 112 archives (88 distinct files, 2.08 GB, 5 local / 107 Drive, md5-verified); 26,098 members listed, 23,118 content-scanned, 518 skipped, 0 unopened, 0 oversized; verdict NO pre-Oct-7 Noter source; 2 NOTER-FOUND = session-log legal-authority evidence only (May 3 2026 Codex scaffold, May 5 2026 docker-compose) | seq 16485 |
| 10 | W2-3 independent verification | JSON counts reconciled exactly (112 rows, 110 NO-NOTER / 2 NOTER-FOUND / 0 UNOPENED); enumeration reproduced independently; end-to-end spot-check re-downloaded the smallest archive (1,032 B exact, 0 matches) | seq 16487 |

Snapshot cross-check (from the PARTIAL, seq 16390, confirmed by the
FINAL): current tree is a superset of every surviving snapshot —
Oct 9 bundle 58 files, Oct 11 bundle 70, Oct 11 tar 70, Oct 9 tar 71 —
zero files missing except SANITIZE-REPORT.json (its disposition is a
separate record). Tree-size correction (seq 16426): 74 working files,
317 including .git — the PARTIAL draft's 315 figure was wrong.

Live re-checks performed when this appendix was recorded (2026-11-25,
factory waves 55–56 lane A): local git earliest commit re-verified as
0187969d7355906a9c6f6be3207b6e16e31fae25 (2026-10-08); Oct 9 and
Oct 11 bundle heads re-verified present in local history, 11/11 head
entries, 0 missing (NTX-142).
