# NTX-141 — Drive tarball hash re-verification record

Recorded 2026-11-25 (wave 55 lane A). Fresh sha256 of both Drive tarballs against the forensic record (ledger seq 16426). The forensic record stored only 8-hex-char prefixes; the full fresh hashes below are now the on-record values for future full-length re-verification.

```
cc80092a940c27df089274d7fd460e336ad2cac97c7d12b8e1768a050ec92c6b  /home/hatch/workspace/noter-forensic/downloads/VM_Backup_20261012_noter.tar.gz
noter.tar.gz: 48ff393e51eecc75e224833669fc8743b59ab87ed3b642f48720d3c060b2018e  /home/hatch/workspace/noter-forensic/downloads/noter.tar.gz
VM tar (drive-restoration copy): cc80092a940c27df089274d7fd460e336ad2cac97c7d12b8e1768a050ec92c6b  /home/hatch/workspace/drive-restoration/phase3/vm-backups-20261012/VM_Backup_20261012_noter.tar.gz
recorded: VM backup tar 339,373 B sha-prefix cc80092a; noter.tar.gz 88,007 B sha-prefix 48ff393e (ledger seq 16426)
```

Result: both tarballs match the recorded values (prefix + exact byte size: VM backup tar 339,373 B / cc80092a; noter.tar.gz 88,007 B / 48ff393e).
