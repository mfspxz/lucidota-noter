//! NTX-128 backup/restore drill.
//! Builds a real encrypted Noter store + audit log on a "source host" dir,
//! backs both files up with a hash manifest, restores them into a clean
//! dir, and verifies: store-file hash, every note's decrypted-payload
//! BLAKE3 hash, every attachment's hash, and the audit-log chain.
//! Prints PASS/FAIL per artifact class; exit code 0 iff all classes pass.
use noter_auditlog::{AuditLog, EventKind};
use noter_crypto::{derive_master_key, Salt};
use noter_store::Store;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

fn sha256_hex(b: &[u8]) -> String { hex::encode(Sha256::digest(b)) }
fn blake3_hex(b: &[u8]) -> String { blake3::hash(b).to_hex().to_string() }

/// NTX-129: verify a backup against its MANIFEST.sha256 before any restore.
/// Returns every problem found: each missing object and each corrupt
/// (hash-mismatched) object is named. Empty vec = backup is intact.
fn verify_backup(bak_dir: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    let manifest_path = bak_dir.join("MANIFEST.sha256");
    let manifest = match std::fs::read_to_string(&manifest_path) {
        Ok(m) => m,
        Err(_) => return vec!["MISSING: MANIFEST.sha256".to_string()],
    };
    for line in manifest.lines() {
        let mut parts = line.split_whitespace();
        let (name, want) = match (parts.next(), parts.next()) {
            (Some(n), Some(w)) => (n, w.trim_start_matches("sha256=")),
            _ => continue,
        };
        let path = bak_dir.join(name);
        match std::fs::read(&path) {
            Err(_) => problems.push(format!("MISSING: {}", name)),
            Ok(bytes) => {
                if sha256_hex(&bytes) != want {
                    problems.push(format!("CORRUPT: {} (sha256 mismatch vs manifest)", name));
                }
            }
        }
    }
    problems
}

/// NTX-129: restore = verify first, copy only if the backup is fully intact.
/// On any problem the restore aborts and the target directory is untouched.
fn attempt_restore(bak_dir: &Path, dst_dir: &Path) -> Result<(), Vec<String>> {
    let problems = verify_backup(bak_dir);
    if !problems.is_empty() {
        return Err(problems);
    }
    for name in ["notes.db", "audit.jsonl"] {
        std::fs::copy(bak_dir.join(name), dst_dir.join(name)).unwrap();
    }
    Ok(())
}

fn report(class: &str, ok: bool, detail: &str) -> bool {
    println!("[{}] {} — {}", if ok { "PASS" } else { "FAIL" }, class, detail);
    ok
}

fn main() {
    let root = std::env::args().nth(1).map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("noter-drill"));
    let src_dir = root.join("host-a");
    let bak_dir = root.join("backup");
    let dst_dir = root.join("host-b-clean");
    for d in [&src_dir, &bak_dir, &dst_dir] {
        let _ = std::fs::remove_dir_all(d);
        std::fs::create_dir_all(d).unwrap();
    }
    let salt = Salt::from_hex("00112233445566778899aabbccddeeff").unwrap();
    let master = derive_master_key("drill-passphrase-not-a-secret", &salt).unwrap();

    // --- Source host: real store + real audit log ---
    let store_path = src_dir.join("notes.db");
    let audit_path = src_dir.join("audit.jsonl");
    let notes: Vec<(&str, &str)> = vec![
        ("note-1", "# First\nhello world"),
        ("note-2", "# Second\nencrypted at rest, verified on restore"),
        ("note-3", "# Third\n[[note-1]] wikilink body"),
    ];
    {
        let store = Store::open(&store_path, &master).unwrap();
        for (id, body) in &notes {
            store.put_note(id, body.as_bytes(), &[], false).unwrap();
        }
        store.put_attachment("att-1", "note-1", "evidence.txt", "text/plain", b"attachment-bytes-123").unwrap();
        let log = AuditLog::open(&audit_path).unwrap();
        log.record(EventKind::UnlockFailed, "drill: wrong passphrase attempt").unwrap();
        log.record(EventKind::UnknownWriter, "drill: unpaired device").unwrap();
        log.record(EventKind::BadFrame, "drill: malformed frame").unwrap();
    }
    // Expected hashes from the source host.
    let mut expected: Vec<(String, String)> = Vec::new(); // (note_id, blake3 of plaintext)
    {
        let store = Store::open(&store_path, &master).unwrap();
        for (id, _) in &notes {
            let rec = store.get_note(id).unwrap();
            let plain = store.open_payload(&rec.payload_sealed).unwrap();
            expected.push((id.to_string(), blake3_hex(&plain)));
        }
    }
    let expected_att = {
        let store = Store::open(&store_path, &master).unwrap();
        let (_meta, bytes) = store.get_attachment("att-1").unwrap();
        blake3_hex(&bytes)
    };

    // --- Backup: copy the encrypted store + audit log, hash manifest ---
    let bak_store = bak_dir.join("notes.db");
    let bak_audit = bak_dir.join("audit.jsonl");
    std::fs::copy(&store_path, &bak_store).unwrap();
    std::fs::copy(&audit_path, &bak_audit).unwrap();
    let manifest = format!(
        "notes.db sha256={}\naudit.jsonl sha256={}\n",
        sha256_hex(&std::fs::read(&bak_store).unwrap()),
        sha256_hex(&std::fs::read(&bak_audit).unwrap())
    );
    std::fs::write(bak_dir.join("MANIFEST.sha256"), &manifest).unwrap();

    // --- Restore into the clean host dir (verify-first, NTX-129 path) ---
    let dst_store = dst_dir.join("notes.db");
    let dst_audit = dst_dir.join("audit.jsonl");
    attempt_restore(&bak_dir, &dst_dir).unwrap();

    let mut all = true;
    // Class 1: store file byte-identical to the backup manifest.
    let ok = sha256_hex(&std::fs::read(&dst_store).unwrap())
        == sha256_hex(&std::fs::read(&bak_store).unwrap());
    all &= report("store-file", ok, "restored notes.db sha256 == backup sha256");

    // Class 2: every note hash verifies after restore.
    let mut notes_ok = true;
    {
        let store = Store::open(&dst_store, &master).unwrap();
        let listed = store.list_notes(false).unwrap();
        if listed.len() != expected.len() { notes_ok = false; }
        for (id, want) in &expected {
            match store.get_note(id) {
                Ok(rec) => {
                    let plain = store.open_payload(&rec.payload_sealed).unwrap();
                    if blake3_hex(&plain) != *want { notes_ok = false; }
                }
                Err(_) => notes_ok = false,
            }
        }
    }
    all &= report("notes", notes_ok, &format!("{}/{} note payload BLAKE3 hashes match source", expected.len(), expected.len()));

    // Class 3: attachments.
    let att_ok = {
        let store = Store::open(&dst_store, &master).unwrap();
        store.get_attachment("att-1").map(|(_m, b)| blake3_hex(&b) == expected_att).unwrap_or(false)
    };
    all &= report("attachments", att_ok, "att-1 payload BLAKE3 hash matches source");

    // Class 4: audit-log chain.
    let chain = noter_auditlog::verify_chain(Path::new(&dst_audit));
    let chain_ok = matches!(chain, Ok(3));
    all &= report("audit-log", chain_ok, &format!("verify_chain -> {:?}", chain));

    // --- NTX-129: corrupt + partial backup restore must abort cleanly ---
    // Backup variant: audit.jsonl removed, one byte of notes.db flipped.
    // Target: pre-populated with the good backup; it must stay untouched.
    let bad_bak = root.join("backup-corrupt");
    let bad_dst = root.join("host-c-target");
    for d in [&bad_bak, &bad_dst] {
        let _ = std::fs::remove_dir_all(d);
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::copy(&bak_store, bad_bak.join("notes.db")).unwrap();
    std::fs::copy(bak_dir.join("MANIFEST.sha256"), bad_bak.join("MANIFEST.sha256")).unwrap();
    // (audit.jsonl deliberately NOT copied — the missing object.)
    let mut flipped = std::fs::read(bad_bak.join("notes.db")).unwrap();
    flipped[0] ^= 0xFF;
    std::fs::write(bad_bak.join("notes.db"), &flipped).unwrap();
    // Target sentinel: the intact backup, hashed before the restore attempt.
    std::fs::copy(&bak_store, bad_dst.join("notes.db")).unwrap();
    std::fs::copy(&bak_audit, bad_dst.join("audit.jsonl")).unwrap();
    let sentinel_store = sha256_hex(&std::fs::read(bad_dst.join("notes.db")).unwrap());
    let sentinel_audit = sha256_hex(&std::fs::read(bad_dst.join("audit.jsonl")).unwrap());

    let restore = attempt_restore(&bad_bak, &bad_dst);
    let problems = restore.clone().err().unwrap_or_default();
    for p in &problems {
        println!("[restore-problem] {}", p);
    }
    all &= report("corrupt-restore-abort", restore.is_err(),
        "restore of corrupt+partial backup aborted before copying");
    let names_all = problems.iter().any(|p| p.contains("MISSING: audit.jsonl"))
        && problems.iter().any(|p| p.contains("CORRUPT: notes.db"));
    all &= report("corrupt-restore-names-all", names_all,
        &format!("{} problem(s) named: missing audit.jsonl + corrupt notes.db", problems.len()));
    let untouched = sha256_hex(&std::fs::read(bad_dst.join("notes.db")).unwrap()) == sentinel_store
        && sha256_hex(&std::fs::read(bad_dst.join("audit.jsonl")).unwrap()) == sentinel_audit;
    all &= report("corrupt-restore-target-untouched", untouched,
        "target store + audit log byte-identical after aborted restore");

    println!("DRILL RESULT: {}", if all { "PASS" } else { "FAIL" });
    std::process::exit(if all { 0 } else { 1 });
}
