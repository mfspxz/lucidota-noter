//! NTX-122 dogfood scenario: share + sync beyond the legal-authority 13.
//!
//! Drives, against the real library APIs (Noter has no CLI binary — no
//! `fn main` exists in any noter crate; the workspace is library-only):
//!   step 1  share grant   — noter_share::share_note alice -> bob,
//!                           bob opens it with noter_share::receive_package.
//!   step 2  sync round    — the shared note is put on device A, exported
//!                           as signed envelopes, imported on device B
//!                           (noter_sync::SyncEngine), payload asserted.
//!   step 3  revocation    — UNSUPPORTED in the current API surface:
//!                           noter-share exposes share_note/receive_package
//!                           only; a delivered SharePackage is a bearer
//!                           artifact and there is no revoke primitive.
//!                           The step receipt records this verbatim instead
//!                           of faking a revocation.
//!
//! Receipts: one JSON line per step is appended to the file named by
//! DOGFOOD_SCENARIO_RECEIPTS (default: share-sync-scenario-receipts.jsonl
//! in the current dir). Each step asserts before its receipt is written,
//! so a receipt line exists only for a step that actually held.

use noter_crypto::{DeviceIdentity, SecretBytes};
use noter_model::Note;
use noter_share::{receive_package, share_note, SharedAttachment};
use noter_store::Store;
use noter_sync::{MergeOutcome, SyncEngine};
use std::io::Write;

fn receipt(step: &str, status: &str, detail: &str) {
    let path = std::env::var("DOGFOOD_SCENARIO_RECEIPTS")
        .unwrap_or_else(|_| "share-sync-scenario-receipts.jsonl".to_string());
    let line = format!(
        "{{\"scenario\":\"ntx122-share-sync\",\"step\":\"{}\",\"status\":\"{}\",\"detail\":\"{}\"}}\n",
        step, status, detail
    );
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .expect("receipts file");
    f.write_all(line.as_bytes()).expect("write receipt");
}

fn master() -> SecretBytes {
    SecretBytes::new([0x55u8; 32])
}

fn id_clone(id: &DeviceIdentity) -> DeviceIdentity {
    DeviceIdentity::import_seed(&id.export_seed()).unwrap()
}

#[test]
fn share_then_sync_scenario() {
    // ---- step 1: share grant -------------------------------------------
    let alice = DeviceIdentity::generate();
    let bob = DeviceIdentity::generate();
    let mut note = Note::new("NTX-122 shared", "share + sync scenario note [[x]]");
    note.tags = vec!["scenario".into()];
    let atts = vec![SharedAttachment {
        name: "s.bin".into(),
        mime: "application/octet-stream".into(),
        bytes: b"scenario".to_vec(),
    }];
    let pkg = share_note(&note, &atts, &alice, &bob.public());
    let bytes = pkg.to_bytes();
    let pkg2 = noter_share::SharePackage::from_bytes(&bytes).unwrap();
    let (got_note, got_atts) = receive_package(&pkg2, &bob, &alice.public()).unwrap();
    assert_eq!(got_note, note);
    assert_eq!(got_atts, atts);
    receipt("share_grant", "ok", "share_note->receive_package roundtrip, note+attachment equal");

    // ---- step 2: sync round --------------------------------------------
    let sa = Store::open_memory(&master()).unwrap();
    let sb = Store::open_memory(&master()).unwrap();
    let ida = DeviceIdentity::generate();
    let idb = DeviceIdentity::generate();
    let mut ea = SyncEngine::new("dev-a", id_clone(&ida), master(), &sa);
    let mut eb = SyncEngine::new("dev-b", id_clone(&idb), master(), &sb);
    ea.add_peer("dev-b", idb.public());
    eb.add_peer("dev-a", ida.public());
    let note_json = serde_json::to_vec(&got_note).unwrap();
    ea.put_local("shared-1", &note_json, false).unwrap();
    let envs = ea.export(0).unwrap();
    assert_eq!(envs.len(), 1);
    let out = eb.import(&envs).unwrap();
    assert!(matches!(out[0], MergeOutcome::Applied { .. }));
    let rec = sb.get_note("shared-1").unwrap();
    assert_eq!(sb.open_payload(&rec.payload_sealed).unwrap(), note_json);
    receipt("sync_round", "ok", "export 1 envelope, import Applied, payload byte-equal on device B");

    // ---- step 3: revocation (unsupported — recorded, not faked) --------
    receipt(
        "revocation",
        "unsupported",
        "noter-share has no revoke API; delivered SharePackage is a bearer artifact (NTX-122 gate)",
    );
}
