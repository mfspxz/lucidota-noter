# Noter — Self-Hosted Operator Manual

Noter is self-hosted: you run your own instance, on your own machine, at
no cost to anyone else. There is no central server. Your notes live in one
encrypted store file on your host, and this manual is all you need to
install Noter, back it up, upgrade it, and rotate key custody.

## What you are operating

- **Store**: a single SQLCipher-encrypted database file. Every note
  payload inside it is additionally sealed (XChaCha20-Poly1305) with a
  payload key. Attachments are sealed the same way.
- **Keys**: one passphrase → Argon2id (with a per-vault salt) → a master
  key → domain-separated subkeys (file key, payload key, sync, airgap,
  device identity). You never handle raw key bytes; the passphrase plus
  the salt is the custody unit.
- **Audit log**: an append-only JSONL file of security events (failed
  unlocks, rejected envelopes, unknown writers). Records are hash-chained:
  each carries a seal over the previous record's seal, so tampering with
  history breaks the chain.
- **Sync (optional)**: devices exchange signed envelopes directly
  (LAN mesh or sealed airgap bundles carried as QR-sized frames). No
  account, no cloud.

## Install

1. Install a Rust toolchain (rustup) — Noter is a Rust workspace, no other
   runtime is needed.
2. Get the source and build in release mode:

   ```sh
   cargo build --release --workspace
   cargo test --workspace   # expect: all green before first use
   ```

3. Choose a vault directory on a disk you control. On first open, the
   store file is created there and initialised with the master key derived
   from your passphrase and a freshly generated salt.
4. **Write the salt down with the passphrase** (see Key custody). Without
   the salt, the passphrase alone cannot re-derive the master key.
5. Record the device identity fingerprint the instance shows on first
   run; other devices pair against that fingerprint.

## Backup

A complete backup is exactly three things, copied while Noter is closed:

1. the encrypted store file,
2. the audit log file,
3. a hash manifest (`MANIFEST.sha256`) listing the SHA-256 of both files.

Keep the backup on media you control. The store file is encrypted, so the
backup is safe to store off-site — but the passphrase and salt are *not*
in the backup and must be kept separately (see Key custody). A backup
without the passphrase+salt is unrecoverable by design.

Verify any backup before trusting it:

```sh
sha256sum -c MANIFEST.sha256
```

For a full end-to-end check — restore the backup to a clean directory,
open it, verify every note hash and the audit-log chain — run the drill:

```sh
~/workspace/noter/drills/backup-restore-drill.sh
```

It prints PASS/FAIL per artifact class (store file, notes, attachments,
audit log) and exits non-zero on any failure.

## Upgrade

1. Stop Noter. Take a backup (above) and verify it.
2. Pull/build the new release:

   ```sh
   cargo build --release --workspace
   cargo test --workspace
   ```

3. Start the new build against the same vault directory. The store opens
   with the same passphrase; the schema is created-if-missing and existing
   rows are preserved.
4. If anything fails, roll back by restoring the pre-upgrade backup and
   running the previous build. Never let two builds write the same vault
   at once.

### Store schema and migration (NTX-132 note, 2026-11-25)

- **Schema versions: there are none.** The store carries no schema-version
  marker (no `user_version` pragma, no version row) as of this writing.
  The entire store schema is three tables — `notes`, `meta`,
  `attachments` — plus one index (`idx_notes_updated`), defined in
  `crates/noter-store/src/store.rs` (`init_schema`).
- **Automatic migration behaviour: create-if-missing only.** Every open
  runs `CREATE TABLE IF NOT EXISTS` / `CREATE INDEX IF NOT EXISTS` for
  the full schema. A store created by an older build opens under a newer
  build with its existing rows untouched; a missing table or index is
  created empty. There are no migration steps, no column transforms, and
  no version-gated upgrade path — if a future release changes a table
  shape, it must ship its own migration, because none exists today.
- **Audit log format**: legacy unchained lines (written before the hash
  chain existed) still parse and stay a legacy unchained prefix; new
  records append as a chained segment (ADR-001 Decision 6). No conversion
  of old lines takes place on upgrade.
- **Backup first**: step 1 above is not optional. Because there is no
  migration machinery, the pre-upgrade backup *is* the rollback mechanism
  (step 4).
- **Verification status**: no automated upgrade test exists in the
  workspace today — the behaviour above is read from the code, not proven
  by a test run. Treat an upgrade of a store you cannot afford to lose as
  unproven until you have restored the pre-upgrade backup once with the
  drill.

## Key custody and rotation

- **Custody**: the passphrase and the salt together are the vault. Store
  them in a password manager or on paper in a place only you control.
  Anyone with both has the vault; anyone missing either has nothing.
- **Rotate the passphrase** (rekey): open the store with the current
  master key and call the store's rekey with a master key derived from
  the new passphrase (and a new salt). Rekey re-encrypts the file and
  payloads under the new subkeys. Afterwards: take a fresh backup, verify
  it with the drill, and destroy backups made under the old passphrase —
  they still open with the old passphrase.
- **Rotate a device identity**: generate a fresh device identity on the
  device, re-pair it with your other devices using its new fingerprint,
  and remove the old identity from every peer's paired list. Envelopes
  from the removed identity are then rejected as unknown-writer events in
  the audit log.
- **Lost passphrase**: there is no recovery and no backdoor. Restore is
  impossible without passphrase+salt; that is the security property, not
  a bug.

## Clean-host smoke test

On a fresh machine: install (above), restore a backup into a new vault
directory, open it with the passphrase, confirm your notes and attachments
read back, and run the backup/restore drill — all four artifact classes
must print PASS. If they do, the manual alone was sufficient.
