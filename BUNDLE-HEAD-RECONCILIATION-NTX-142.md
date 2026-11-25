# NTX-142 — Bundle head reconciliation record

Recorded 2026-11-25 (wave 55 lane A). Head-by-head check of the Oct 9 and Oct 11 2026 git bundles against local history in this repository, produced by the check now landed as code in `drills/bundle-head-check.sh`. Result: 11/11 head entries PRESENT, 0 MISSING; both bundles verify as complete histories.

```
NTX-142 bundle head check, 2026-11-25T22:34:55Z, local repo HEAD 6b3e2fed20da0be21711eaf543daa515ef3704b1
== /home/hatch/workspace/backups/20261009T141146Z/git/noter.bundle
The bundle records a complete history.
The bundle uses this hash algorithm: sha1
PRESENT 0187969d7355906a9c6f6be3207b6e16e31fae25 refs/heads/eval-base
PRESENT dcdac0163be5ccb7d8083df0bc1a8376205fb070 refs/heads/master
PRESENT 0187969d7355906a9c6f6be3207b6e16e31fae25 refs/remotes/origin/eval-base
PRESENT dcdac0163be5ccb7d8083df0bc1a8376205fb070 refs/remotes/origin/master
PRESENT dcdac0163be5ccb7d8083df0bc1a8376205fb070 HEAD
== /home/hatch/workspace/backups/20261011T033259Z/git/noter.bundle
The bundle records a complete history.
The bundle uses this hash algorithm: sha1
PRESENT 0187969d7355906a9c6f6be3207b6e16e31fae25 refs/heads/eval-base
PRESENT 4eb7d9c03727f448222f4f53be7578a1e2203a20 refs/heads/master
PRESENT 0187969d7355906a9c6f6be3207b6e16e31fae25 refs/remotes/origin/eval-base
PRESENT cd39b6da0486f56be8520f910581c5bcce0d79b1 refs/remotes/origin/master
PRESENT 4eb7d9c03727f448222f4f53be7578a1e2203a20 HEAD
PRESENT dcdac0163be5ccb7d8083df0bc1a8376205fb070 worktrees/verdict-wt-u_5b7yho/HEAD
```
