# NTX-145 — Disposition record: SANITIZE-REPORT.json

**What the file was.** A sanitization summary report (JSON, 168 bytes) produced when the
Indy_Reads "forreview-clean-only" snapshot was generated. Verbatim contents (live read
2026-11-25): files_seen 173, files_written 157, binaries_dropped 16,
secrets_redacted 67, profanity_censored 10, slur_flag_files [], errors [].

**Live re-check (cite-or-caveat — premise corrected).** The order's premise, from the
NTX-145 board row ("The forensic comparison found zero files missing from the current
tree except SANITIZE-REPORT.json"), does NOT hold against the restored tree:
- The file EXISTS at /home/hatch/workspace/restored/indy-reads/forreview-clean-only/SANITIZE-REPORT.json
- sha256 = 1cee9a5c58d61de76cdb5898b344da299eae578952158166e0c43bd567bf0e80 — matches
  the IR revision exactly AND line 12 of the restored tree's own MANIFEST.sha256
  (288 entries).
- It is the SOLE remaining file in forreview-clean-only/ — i.e. the report survives
  while the 157 sanitized payload files it describes are absent from that directory.

**Disposition.** The absence recorded by the forensic comparison is CORRECTED for the
report itself: it is present, hash-verified, and catalogued in the tree manifest, so
no restoration action is needed or taken. What is actually absent is the snapshot
payload (157 files) the report describes; whether that payload's absence is
intentional is UNKNOWN from the sources resolved for this order — not guessed here.
No file was moved, copied, or deleted by this lane (archive-don't-delete).
