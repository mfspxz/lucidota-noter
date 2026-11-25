# Noter deployment evidence pack (NTX-134)

Assembled 2026-11-25 (factory waves 55–56, lane A). This pack is itself
signed; verify with `pl wsign op=verify file=<this file>`.

## 1. Release manifest hash

- `dev-loop-manifest.json` sha256:
  `88c648436790dfbe382d1dcd3a1a2a0afd010fdacb44ca9fddeeda5046d29ad2`
- Dev-loop receipt set (lucidota-receipt/1 envelopes, in
  `dev-loop/receipts/`):
  - build.json sha256 `43953b818c55881eb8421490d61a1bb1f26b93d482401eb54e5aacfecc30a211`
    (14 crates, exit 0)
  - test.json sha256 `f307bc86e6a4445499c782f0627c3a28fc0d16f816fd1ef7138487f93c8838eb`
    (verdict pass; workspace "150 passed 0 failed 2 ignored",
    ledger seq 16431)
  - redteam.json sha256 `17d8745df4ec9cdf91a99c26187d03ed04c2830b2298813903287d43f833ec86`
  - sign.json sha256 `ffa06345d2cb1735325689e1920059026533f6a1cbdcfe835e8d2eaa114dded1`
  - observe.json sha256 `239b117aa5f7ff3c17bb5b2c640795be8acfc09c37a13f9f320f195796e88c98`

## 2. Clean-host smoke output

The operator manual's clean-host smoke test is the backup/restore drill
(restore into a clean directory, open, verify). Fresh run 2026-11-25
against HEAD 00177427723238b72ac7718712e7c4ba8446f2e4, full output in
the lane evidence file (NTX-129/drill-output.txt):

```
[PASS] store-file — restored notes.db sha256 == backup sha256
[PASS] notes — 3/3 note payload BLAKE3 hashes match source
[PASS] attachments — att-1 payload BLAKE3 hash matches source
[PASS] audit-log — verify_chain -> Ok(3)
[PASS] corrupt-restore-abort — restore of corrupt+partial backup aborted before copying
[PASS] corrupt-restore-names-all — 2 problem(s) named: missing audit.jsonl + corrupt notes.db
[PASS] corrupt-restore-target-untouched — target store + audit log byte-identical after aborted restore
DRILL RESULT: PASS (exit 0)
```

## 3. Restore-drill receipts

- Standing drill-run backup manifest (`drills/drill-run/backup/MANIFEST.sha256`,
  file sha256 `fffc53940fbb1e9253e9d6dede9d0c4d1cbb6edfb0b7cd3b7de5d5f15d47da84`):
  - notes.db sha256 `0899ffc84f548016b9807bd1c959eb0aa83bf8ac70576627b90fdac444e545ef`
  - audit.jsonl sha256 `d872c9bc4b87735c8926278c10a2b8a78491bb4356ae7d68e5dad6b9dbaf5dd6`
- The fresh drill run in §2 regenerated its own backup + manifest under
  the lane evidence tree and verified every artifact class against it
  (store file, notes, attachments, audit-log chain) before the
  corrupt-restore scenario ran.

## Boundary

The drill is a same-host clean-directory restore, which is the smoke
test the manual specifies; no separate physical clean host was used.
Test/build receipts are the dev-loop set on disk at assembly time
(ledger seq 16431 for the test verdict).
