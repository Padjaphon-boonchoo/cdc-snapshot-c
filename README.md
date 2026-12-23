# CDC Snapshot Backup Engine (`cdc-snapshot-c`)

Zero-dependency **C11 Content-Defined Chunking (CDC) Incremental Snapshot Backup Engine** (inspired by Restic/Borg): uses a **Gear Rolling Hash**, **FIPS 180-4 SHA-256 content-addressed chunk store**, point-in-time snapshot manifests, SHA-256-checked restoration of file contents, and repository integrity verification (chunk rehashing plus snapshot/reference checks).

[![CI](https://github.com/Padjaphon-boonchoo/cdc-snapshot-c/actions/workflows/ci.yml/badge.svg)](https://github.com/Padjaphon-boonchoo/cdc-snapshot-c/actions/workflows/ci.yml)

## Why Content-Defined Chunking

Fixed-size chunking loses deduplication when bytes are inserted or deleted near the start of a file because every subsequent block boundary shifts. **Gear Rolling Hash CDC** (`[2 KiB, 8 KiB avg, 32 KiB max]`) anchors cut points to byte content so prepending bytes only invalidates the first 1–2 chunks while reusing the rest.

## Build & Test (ASan + UBSan)

```zsh
make
make test
```

## CLI Usage

```zsh
./build/cdc-snap init ./backup_repo
./build/cdc-snap backup ./backup_repo ./important_docs snap_2026_12_11
./build/cdc-snap verify ./backup_repo
./build/cdc-snap restore ./backup_repo snap_2026_12_11 ./restored_docs
```

## Integrity & Crash Safety

- **Chunks** are written to a temp file, `fsync`ed and `rename`d into `chunks/<sha256>`, so a crash never leaves a truncated chunk under its final name. A chunk whose size does not match is rewritten on the next backup.
- **Snapshots** are written to a temp file and renamed to `snapshots/<name>.snap` only after the whole walk succeeds. Every manifest ends with an `E` record carrying the file and chunk counts; restore and verify reject snapshots that are malformed, truncated or have mismatched counts.
- **Restore** validates the whole manifest before writing anything, checks each restored file's SHA-256, and writes each file via a temp name. Manifest paths that are absolute or contain a `..`/`.` component are rejected.
- **`verify`** rehashes every chunk file and also walks every snapshot, checking that each referenced chunk exists, has the recorded size and a verified hash. It exits non-zero on any corrupt chunk, missing chunk or invalid snapshot.

## Scope & Limitations

- Restoration is **bit-exact for regular file contents only**. File mode, ownership, timestamps, xattrs, empty directories and hard links are not recorded or restored.
- **Symbolic links are skipped** during backup (never followed), which avoids directory loops and reading files outside the source tree. Sockets, FIFOs and devices are skipped too (a warning is printed).
- Names containing control characters (e.g. newline or tab) are **skipped with a warning**, because the manifest is a line/tab based text format.
- Paths (repo + relative path) are limited to 1023 bytes; longer paths make the backup fail with an explicit error instead of being silently truncated.
- Each file is read fully into RAM before chunking, so very large files need matching memory.
- No encryption, compression, pruning/garbage collection or locking for concurrent writers.
