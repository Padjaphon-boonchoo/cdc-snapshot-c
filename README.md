# CDC Snapshot Backup Engine (`cdc-snapshot-c`)

Zero-dependency **C11 Content-Defined Chunking (CDC) Incremental Snapshot Backup Engine** (inspired by Restic/Borg): uses a **Gear Rolling Hash**, **FIPS 180-4 SHA-256 content-addressed chunk store**, point-in-time snapshot manifests, bit-exact file restoration, and full repository integrity verification.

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
