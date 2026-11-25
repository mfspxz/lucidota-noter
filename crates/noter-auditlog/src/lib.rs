//! NOTER-013: append-only JSONL security-event log.
//!
//! Records what the crypto core *rejects*: failed unlocks, failed
//! decryptions, rejected envelopes, unknown writers, invalid signatures,
//! malformed frames. Append-only; one JSON object per line.
//!
//! ## Hash chain (TREATMENT-VERIFIER-ORGANELLES, ADR-001)
//!
//! Every record written by this version carries `seq`, `prev_hash`, and
//! `seal` under the estate-wide chain rule (ADR-001 Decision 1):
//! `seal = sha256(canonical(record minus seal))`, where the canonical
//! preimage is the sorted-key compact JSON of
//! `{seq, ts, kind, detail, prev_hash}`; each record's `prev_hash` is
//! the previous chained record's `seal` (first: `"GENESIS"`).
//!
//! Legacy lines written before the chain existed (no chain fields)
//! still parse — their chain fields default to empty — and are treated
//! as a legacy unchained prefix: readable history, never silently
//! upgraded to "chained" (ADR-001 Decision 6).
//!
//! Detection properties, stated honestly: interior truncation,
//! insertion, reordering, and content edits break the chain and are
//! detected by `verify_chain`. A bare chain cannot detect *tail*
//! truncation (a shorter valid prefix is still a valid chain) — that is
//! what `verify_against_anchor` is for: the chain head + count are
//! anchored externally (TriPartoken anchor record, ADR-001 D4) and any
//! tail rewrite or truncation mismatches the anchor.
//!
//! The log is a user-reviewable audit trail, not a control: logging
//! failures must NEVER break the operation being logged (callers use
//! `record()` and ignore its `Err`, or the `log()` convenience).

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const GENESIS: &str = "GENESIS";
pub const EXPORT_FORMAT: &str = "lucidota-chain-export/1";

/// Security-relevant events. Serialized as their variant name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventKind {
    /// Vault open failed (wrong passphrase or corrupt/tampered file).
    UnlockFailed,
    /// AEAD decryption rejected (wrong key, bit-flip, tamper).
    DecryptFailed,
    /// Sync envelope failed verification (bad sig, stale, malformed).
    EnvelopeRejected,
    /// Envelope signed by a device that is not paired.
    UnknownWriter,
    /// Signature present but invalid for the claimed writer.
    SignatureInvalid,
    /// Share package sender does not match the package signature.
    SenderMismatch,
    /// Mesh/airgap frame could not be parsed.
    BadFrame,
}

/// One recorded event, as stored on disk. The chain fields default to
/// empty/zero so pre-chain legacy lines still deserialize.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub ts: u64,
    pub kind: EventKind,
    pub detail: String,
    /// Position within the chained segment (0-based). Legacy: 0.
    #[serde(default)]
    pub seq: u64,
    /// Previous chained record's seal, or GENESIS. Legacy: "".
    #[serde(default)]
    pub prev_hash: String,
    /// sha256 over the canonical record minus `seal`. Legacy: "".
    #[serde(default)]
    pub seal: String,
}

impl Record {
    /// True iff this record was written with chain fields.
    pub fn is_chained(&self) -> bool {
        !self.seal.is_empty()
    }

    /// The seal for a record with the given fields, per ADR-001 D1/D6.
    pub fn compute_seal(seq: u64, ts: u64, kind: EventKind, detail: &str, prev_hash: &str) -> String {
        let mut m = Map::new();
        m.insert("detail".into(), Value::from(detail));
        m.insert(
            "kind".into(),
            serde_json::to_value(kind).unwrap_or(Value::Null),
        );
        m.insert("prev_hash".into(), Value::from(prev_hash));
        m.insert("seq".into(), Value::from(seq));
        m.insert("ts".into(), Value::from(ts));
        sha256_hex(canonical(&Value::Object(m)).as_bytes())
    }

    fn seal_for(&self) -> String {
        Self::compute_seal(self.seq, self.ts, self.kind, &self.detail, &self.prev_hash)
    }
}

/// Canonical JSON per the PL contract: keys explicitly sorted,
/// compact separators. (This crate's values contain no floats.)
fn canonical(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut entries: Vec<(&String, &Value)> = m.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = String::from("{");
            for (i, (k, val)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                out.push_str(&canonical(val));
            }
            out.push('}');
            out
        }
        Value::Array(a) => {
            let mut out = String::from("[");
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&canonical(x));
            }
            out.push(']');
            out
        }
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for &b in digest.iter() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Merkle root over record seals — the ADR-001 D4 definition (odd leaf
/// promoted unchanged; empty chain = sha256 of the empty string).
pub fn merkle_root(seals: &[String]) -> String {
    if seals.is_empty() {
        return sha256_hex(b"");
    }
    let mut level: Vec<Vec<u8>> = seals.iter().map(|s| unhex(s)).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                let mut both = level[i].clone();
                both.extend_from_slice(&level[i + 1]);
                next.push(sha2_bytes(&both));
            } else {
                next.push(level[i].clone());
            }
            i += 2;
        }
        level = next;
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in level[0].iter() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn sha2_bytes(data: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).to_vec()
}

#[derive(Debug, Clone, Default)]
struct ChainState {
    next_seq: u64,
    head: String,
}

impl ChainState {
    /// Rebuild the chain state from an existing file's contents: the
    /// chained segment continues from its last seal; a legacy-only file
    /// starts a fresh chained segment at GENESIS (the legacy prefix
    /// stays unchained, per ADR-001 D6).
    fn scan(path: &Path) -> io::Result<Self> {
        let mut st = ChainState {
            next_seq: 0,
            head: GENESIS.to_string(),
        };
        if !path.exists() {
            return Ok(st);
        }
        for rec in read_all_strict(path)? {
            if rec.is_chained() {
                st.next_seq = rec.seq + 1;
                st.head = rec.seal.clone();
            }
        }
        Ok(st)
    }
}

/// Append-only security-event log. Internally synchronized so an `&App`
/// can record from shared references.
pub struct AuditLog {
    inner: Mutex<(File, ChainState)>,
}

impl AuditLog {
    /// Open (creating if needed) the log file for appending. The chain
    /// continues from the file's existing chained segment.
    pub fn open(path: &Path) -> io::Result<Self> {
        let state = ChainState::scan(path)?;
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            inner: Mutex::new((file, state)),
        })
    }

    /// Record one event, chained. Fails only on IO errors; callers
    /// logging from error paths should ignore the result (fail-open).
    pub fn record(&self, kind: EventKind, detail: &str) -> io::Result<()> {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("audit log mutex poisoned"))?;
        let (file, state) = &mut *guard;
        let mut rec = Record {
            ts,
            kind,
            detail: detail.to_string(),
            seq: state.next_seq,
            prev_hash: state.head.clone(),
            seal: String::new(),
        };
        rec.seal = rec.seal_for();
        let mut line = serde_json::to_vec(&rec)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        line.push(b'\n');
        file.write_all(&line)?;
        file.flush()?;
        state.next_seq += 1;
        state.head = rec.seal.clone();
        Ok(())
    }

    /// Convenience: record and swallow errors (fail-open).
    pub fn log(&self, kind: EventKind, detail: &str) {
        let _ = self.record(kind, detail);
    }
}

/// Read back every well-formed record in a log file. Malformed lines
/// are skipped (the log is an audit trail, not a trust root).
pub fn read_all(path: &Path) -> io::Result<Vec<Record>> {
    let f = File::open(path)?;
    let mut out = Vec::new();
    for line in BufReader::new(f).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(rec) = serde_json::from_str::<Record>(&line) {
            out.push(rec);
        }
    }
    Ok(out)
}

/// Read every record, failing on the first malformed line. Used by the
/// verification paths, where silently skipping a line would hide
/// exactly the tampering being looked for.
pub fn read_all_strict(path: &Path) -> io::Result<Vec<Record>> {
    let f = File::open(path)?;
    let mut out = Vec::new();
    for (n, line) in BufReader::new(f).lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let rec = serde_json::from_str::<Record>(&line).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("line {}: malformed record: {e}", n + 1),
            )
        })?;
        out.push(rec);
    }
    Ok(out)
}

/// The chained segment of a log, in file order (legacy prefix excluded).
pub fn chained_records(path: &Path) -> io::Result<Vec<Record>> {
    Ok(read_all_strict(path)?
        .into_iter()
        .filter(|r| r.is_chained())
        .collect())
}

/// Verify the chained segment of a log file: seq consecutive from 0,
/// prev_hash linkage from GENESIS, every seal recomputed. Returns the
/// number of chained records. Detects interior truncation, insertion,
/// reordering, and content edits. Does NOT detect tail truncation —
/// use `verify_against_anchor` for that.
pub fn verify_chain(path: &Path) -> Result<usize, String> {
    let recs = chained_records(path).map_err(|e| e.to_string())?;
    let mut prev = GENESIS.to_string();
    for (i, rec) in recs.iter().enumerate() {
        if rec.seq != i as u64 {
            return Err(format!(
                "chained record {i}: seq {} != position {i} (insertion, reordering, or interior truncation)",
                rec.seq
            ));
        }
        if rec.prev_hash != prev {
            return Err(format!(
                "chained record {i}: prev_hash mismatch (recorded {}, expected {prev}) — chain broken here",
                rec.prev_hash
            ));
        }
        let want = rec.seal_for();
        if rec.seal != want {
            return Err(format!(
                "chained record {i}: seal mismatch (recorded {}, computed {want}) — content edited after sealing",
                rec.seal
            ));
        }
        prev = rec.seal.clone();
    }
    Ok(recs.len())
}

/// The current chain head (last chained seal) and chained count.
pub fn chain_head(path: &Path) -> io::Result<(String, usize)> {
    let recs = chained_records(path)?;
    let head = recs
        .last()
        .map(|r| r.seal.clone())
        .unwrap_or_else(|| GENESIS.to_string());
    Ok((head, recs.len()))
}

/// Verify a log against an external anchor (chain head + count, as
/// recorded in a TriPartoken anchor record). This is the check that
/// detects tail truncation and post-anchor rewrites.
pub fn verify_against_anchor(
    path: &Path,
    expected_head: &str,
    expected_count: usize,
) -> Result<(), String> {
    verify_chain(path)?;
    let (head, count) = chain_head(path).map_err(|e| e.to_string())?;
    if count != expected_count {
        return Err(format!(
            "anchor mismatch: count (local {count}, anchored {expected_count}) — records added or removed since anchoring"
        ));
    }
    if head != expected_head {
        return Err(format!(
            "anchor mismatch: chain_head (local {head}, anchored {expected_head}) — local history rewritten or truncated"
        ));
    }
    Ok(())
}

/// Produce the canonical chain export (ADR-001 D6): the document the
/// verifier organelles consume unchanged. `manifest_hash` is sha256 of
/// this system's manifest bytes, supplied by the caller.
pub fn export_canonical(
    path: &Path,
    system_id: &str,
    key_id: &str,
    manifest_hash: &str,
) -> io::Result<Value> {
    let all = read_all_strict(path)?;
    let legacy = all.iter().filter(|r| !r.is_chained()).count();
    let chained: Vec<&Record> = all.iter().filter(|r| r.is_chained()).collect();
    let seals: Vec<String> = chained.iter().map(|r| r.seal.clone()).collect();
    let head = seals
        .last()
        .cloned()
        .unwrap_or_else(|| GENESIS.to_string());
    let entries: Vec<Value> = chained
        .iter()
        .map(|r| serde_json::to_value(r).unwrap_or(Value::Null))
        .collect();
    Ok(serde_json::json!({
        "format": EXPORT_FORMAT,
        "system_id": system_id,
        "key_id": key_id,
        "manifest_hash": manifest_hash,
        "legacy_prefix_count": legacy,
        "count": chained.len(),
        "chain_head": head,
        "merkle_root": merkle_root(&seals),
        "entries": entries,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    fn tmp(name: &str) -> std::path::PathBuf {
        env::temp_dir().join(format!("auditlog-test-{name}.jsonl"))
    }

    #[test]
    fn creates_and_roundtrips() {
        let p = tmp("roundtrip");
        let _ = std::fs::remove_file(&p);
        let log = AuditLog::open(&p).unwrap();
        log.record(EventKind::UnlockFailed, "wrong passphrase").unwrap();
        log.record(EventKind::UnknownWriter, "dev-9f3c").unwrap();
        let recs = read_all(&p).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].kind, EventKind::UnlockFailed);
        assert_eq!(recs[0].detail, "wrong passphrase");
        assert_eq!(recs[1].kind, EventKind::UnknownWriter);
        assert!(recs[1].ts >= recs[0].ts);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn appends_across_reopens() {
        let p = tmp("append");
        let _ = std::fs::remove_file(&p);
        AuditLog::open(&p).unwrap().log(EventKind::BadFrame, "a");
        AuditLog::open(&p).unwrap().log(EventKind::BadFrame, "b");
        let recs = read_all(&p).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].detail, "a");
        assert_eq!(recs[1].detail, "b");
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn malformed_lines_skipped() {
        let p = tmp("malformed");
        std::fs::write(&p, "not json\n{\"ts\":1,\"kind\":\"BadFrame\",\"detail\":\"x\"}\n").unwrap();
        let recs = read_all(&p).unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].detail, "x");
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn kind_names_stable() {
        // Wire format stability: variant names are the on-disk kind strings.
        let s = serde_json::to_string(&EventKind::SenderMismatch).unwrap();
        assert_eq!(s, "\"SenderMismatch\"");
    }

    #[test]
    fn chain_verifies_and_continues_across_reopens() {
        let p = tmp("chain");
        let _ = std::fs::remove_file(&p);
        {
            let log = AuditLog::open(&p).unwrap();
            log.record(EventKind::UnlockFailed, "one").unwrap();
            log.record(EventKind::DecryptFailed, "two").unwrap();
        }
        {
            let log = AuditLog::open(&p).unwrap();
            log.record(EventKind::BadFrame, "three").unwrap();
        }
        let recs = read_all(&p).unwrap();
        assert_eq!(recs.len(), 3);
        assert!(recs.iter().all(|r| r.is_chained()));
        assert_eq!(recs[0].prev_hash, GENESIS);
        assert_eq!(recs[1].prev_hash, recs[0].seal);
        assert_eq!(recs[2].prev_hash, recs[1].seal);
        assert_eq!(verify_chain(&p).unwrap(), 3);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn content_edit_detected() {
        let p = tmp("tamper");
        let _ = std::fs::remove_file(&p);
        let log = AuditLog::open(&p).unwrap();
        log.record(EventKind::UnlockFailed, "one").unwrap();
        log.record(EventKind::UnlockFailed, "two").unwrap();
        drop(log);
        let text = std::fs::read_to_string(&p).unwrap();
        std::fs::write(&p, text.replacen("one", "eno", 1)).unwrap();
        assert!(verify_chain(&p).is_err());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn interior_truncation_and_reorder_detected() {
        let p = tmp("interior");
        let _ = std::fs::remove_file(&p);
        let log = AuditLog::open(&p).unwrap();
        for d in ["a", "b", "c", "d"] {
            log.record(EventKind::BadFrame, d).unwrap();
        }
        drop(log);
        let lines: Vec<String> = std::fs::read_to_string(&p)
            .unwrap()
            .lines()
            .map(|s| s.to_string())
            .collect();
        // Remove an interior line.
        let cut: Vec<&String> = [&lines[0], &lines[1], &lines[3]].into_iter().collect();
        std::fs::write(&p, cut.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("\n") + "\n").unwrap();
        assert!(verify_chain(&p).is_err());
        // Reorder two lines.
        let swapped: Vec<&String> = [&lines[0], &lines[2], &lines[1], &lines[3]].into_iter().collect();
        std::fs::write(&p, swapped.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("\n") + "\n").unwrap();
        assert!(verify_chain(&p).is_err());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn tail_truncation_detected_only_by_anchor() {
        let p = tmp("tail");
        let _ = std::fs::remove_file(&p);
        let log = AuditLog::open(&p).unwrap();
        for d in ["a", "b", "c"] {
            log.record(EventKind::BadFrame, d).unwrap();
        }
        drop(log);
        let (head, count) = chain_head(&p).unwrap();
        assert_eq!(count, 3);
        // Truncate the tail: the bare chain still verifies (honest
        // bound), the anchor check must fail.
        let lines: Vec<String> = std::fs::read_to_string(&p)
            .unwrap()
            .lines()
            .map(|s| s.to_string())
            .collect();
        std::fs::write(&p, lines[..2].join("\n") + "\n").unwrap();
        assert_eq!(verify_chain(&p).unwrap(), 2);
        let err = verify_against_anchor(&p, &head, count).unwrap_err();
        assert!(err.contains("anchor mismatch"), "{err}");
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn legacy_lines_readable_and_stay_unchained() {
        let p = tmp("legacy");
        std::fs::write(
            &p,
            "{\"ts\":1,\"kind\":\"BadFrame\",\"detail\":\"old\"}\n",
        )
        .unwrap();
        let recs = read_all(&p).unwrap();
        assert_eq!(recs.len(), 1);
        assert!(!recs[0].is_chained());
        // New records chain from GENESIS; the legacy prefix is untouched.
        let log = AuditLog::open(&p).unwrap();
        log.record(EventKind::BadFrame, "new").unwrap();
        drop(log);
        let recs = read_all(&p).unwrap();
        assert_eq!(recs.len(), 2);
        assert!(recs[1].is_chained());
        assert_eq!(recs[1].prev_hash, GENESIS);
        assert_eq!(verify_chain(&p).unwrap(), 1);
        let export = export_canonical(&p, "noter", "test-key", "00").unwrap();
        assert_eq!(export["legacy_prefix_count"], 1);
        assert_eq!(export["count"], 1);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn export_shape_and_head() {
        let p = tmp("export");
        let _ = std::fs::remove_file(&p);
        let log = AuditLog::open(&p).unwrap();
        log.record(EventKind::UnlockFailed, "x").unwrap();
        log.record(EventKind::UnlockFailed, "y").unwrap();
        drop(log);
        let export = export_canonical(&p, "noter", "test-key", "ab").unwrap();
        assert_eq!(export["format"], EXPORT_FORMAT);
        assert_eq!(export["count"], 2);
        let recs = read_all(&p).unwrap();
        assert_eq!(export["chain_head"], recs[1].seal);
        assert_eq!(export["entries"][0]["detail"], "x");
        let _ = std::fs::remove_file(&p);
    }
}
