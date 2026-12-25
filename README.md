# atlas-luks

[![crates.io](https://img.shields.io/crates/v/atlas-luks.svg)](https://crates.io/crates/atlas-luks) [![docs](https://img.shields.io/badge/docs-disk--atlas.julianloy.com-blue)](https://disk-atlas.julianloy.com/docs) [![CI](https://github.com/05Narwhal/atlas-luks/actions/workflows/ci.yml/badge.svg)](https://github.com/05Narwhal/atlas-luks/actions/workflows/ci.yml) ![License](https://img.shields.io/crates/l/atlas-luks.svg)

**Read and write LUKS1 and LUKS2 encrypted volumes: unlock with a password and use the decrypted payload as a `BlockSource` or a `BlockTarget`.**

LUKS is the standard disk encryption format on Linux. `atlas-luks` parses the header, finds the volume key from a password, and returns a `BlockSource` that decrypts the payload sector by sector as it is read, so the result goes straight to a filesystem reader. Opened over a writable target, the same payload encrypts what is written to it, so a filesystem writer works through it unchanged; the header and key slots are never written.

## Features

- **LUKS1 and LUKS2** headers.
- Keyslot unlock with **PBKDF2 or Argon2**, with caps on the work a header may ask for, so a hostile header cannot demand unbounded time or memory.
- **AES-XTS and AES-CBC** sector decryption and encryption; runs of 512 KiB and more go over up to 4 threads.
- `luks::open_writable(target)` and `Luks::unlock_target(password)` give the payload as a `BlockTarget` that encrypts as it writes (a sector a write only partly covers is read and decrypted first; nothing is cached). `Luks::write_refusal` names a layout whose payload would overlap the header or key material (a detached header, a hostile header), which is never opened for writing. Volumes with integrity (dm-integrity) or a re-encryption in progress are refused.
- `luks::mount(source, mounter)` gives one locked volume whose `unlock` decrypts the payload and passes it to a `Mounter` you supply, because this crate reads no filesystem itself.

## Quick start

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::io::block::BlockSource;
use atlas_fs_core::io::file::FileSource;

let source: Arc<dyn BlockSource> = Arc::new(FileSource::open(Path::new("volume.img"))?);
let volume = atlas_luks::luks::open(source)?;
let payload = volume.unlock_source("password")?;
println!("{} bytes of decrypted payload", payload.len());
```

## Handling secrets

The password, derived keys, keyslot material and volume key live in `Zeroizing` buffers and are wiped when dropped. Nothing formats or logs one, and no key-holding type derives `Debug`.

## Public modules

`kdf` (PBKDF2, Argon2 and the anti-forensic merge), `xts` (AES-XTS written over the `aes` block cipher) and `source` (`Decrypted`, the decrypting `BlockSource`) are public because `atlas-bitlocker` shares them.

## Safety and robustness

- **No `unsafe`.** The crate is `#![forbid(unsafe_code)]`.
- **On-disk bytes are hostile.** Every length, offset and count read from a disk is validated before use. Damage is returned as an error, never a panic, an unchecked index or an unbounded loop.
- **Lints enforce it.** Clippy's `indexing_slicing`, `arithmetic_side_effects`, `unwrap_used`, `expect_used` and `panic` lints are on for the library code.
- **Writes only where asked.** Nothing is written unless the caller opened the volume with `open_writable`, and then only inside the encrypted payload range.

## Feature flags

- `test-util`: exposes the test images (real `cryptsetup` results, stored compressed) that this crate's own tests and fuzz seeds are built from, for tests of crates built on it. It adds a dependency on `zstd` and is not part of the stable API.

## Install

```toml
[dependencies]
atlas-luks = "26.2.0-a"
```

Versions follow `26.MAJOR.MINOR-STAGE`: the year, the major and minor version, and a stage letter (`a` alpha, `b` beta, `s` stable). Cargo treats a stage suffix as a pre-release, so name the version exactly as above.

Minimum supported Rust version: 1.88 (edition 2024).

## Documentation

Guides and reference live at [disk-atlas.julianloy.com/docs](https://disk-atlas.julianloy.com/docs).

## Licence

Licensed under either of Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or MIT license
([LICENSE-MIT](LICENSE-MIT)) at your option.

<!-- atlas-family -->
## The atlas family

`atlas-luks` is one of the `atlas-*` crates: read-only, safe-Rust readers for disk formats, built for [Disk Atlas](https://github.com/05Narwhal/DiskAtlas), a fast cross-platform file explorer that reads disks the host OS cannot. They share the traits in [`atlas-fs-core`](https://github.com/05Narwhal/atlas-fs-core).

| Crate | What it reads |
|---|---|
| [`atlas-fs-core`](https://github.com/05Narwhal/atlas-fs-core) | Core traits and types for reading filesystems and disk images: BlockSource, FileSystem, DirStream and one error type |
| [`atlas-partition`](https://github.com/05Narwhal/atlas-partition) | Read GPT, MBR and Apple Partition Map partition tables, with damage reported instead of hidden |
| [`atlas-fat`](https://github.com/05Narwhal/atlas-fat) | Read FAT12, FAT16 and FAT32 volumes: boot sector, cluster chains, 8.3 and long names |
| [`atlas-exfat`](https://github.com/05Narwhal/atlas-exfat) | Read exFAT volumes: boot sector, allocation bitmap, entry sets, contiguous and chained files |
| [`atlas-ntfs`](https://github.com/05Narwhal/atlas-ntfs) | Read NTFS volumes: MFT records, attribute lists, $I30 indexes, LZNT1 compression, alternate data streams and reparse points |
| [`atlas-hfsplus`](https://github.com/05Narwhal/atlas-hfsplus) | Read HFS+ and HFSX volumes: catalog and extents B-trees, hard links, decmpfs compression, extended attributes and journal replay |
| [`atlas-hfs`](https://github.com/05Narwhal/atlas-hfs) | Read classic HFS (Mac OS Standard) volumes: master directory block, catalog and extents B-trees, forks, Mac text encodings |
| [`atlas-apfs`](https://github.com/05Narwhal/atlas-apfs) | Read APFS containers: checkpoints, object maps, volumes, snapshots, sealed volumes, extended attributes and decmpfs compression |
| [`atlas-btrfs`](https://github.com/05Narwhal/atlas-btrfs) | Read Btrfs volumes: chunk map, subvolumes, inline, regular and sparse extents, zlib, LZO and zstd compression, crc32c checksums |
| [`atlas-xfs`](https://github.com/05Narwhal/atlas-xfs) | Read XFS volumes, versions 4 and 5: shortform, block, leaf and node directories, extent and B-tree data forks |
| [`atlas-iso9660`](https://github.com/05Narwhal/atlas-iso9660) | Read ISO 9660 (ECMA-119) discs with Joliet and Rock Ridge extensions |
| [`atlas-udf`](https://github.com/05Narwhal/atlas-udf) | Read UDF (ECMA-167, OSTA UDF 1.02 to 2.60) discs and images: metadata partitions, extended entries, sparse files |
| [`atlas-dmg`](https://github.com/05Narwhal/atlas-dmg) | Read Apple disk images (UDIF .dmg): zlib, bzip2, LZFSE, LZMA and ADC chunks, plus a bounded property list parser |
| [`atlas-sparsebundle`](https://github.com/05Narwhal/atlas-sparsebundle) | Read Apple sparse bundle and sparse image disk images |
| [`atlas-dc42`](https://github.com/05Narwhal/atlas-dc42) | Read DiskCopy 4.2 floppy disk images |
| [`atlas-vhd`](https://github.com/05Narwhal/atlas-vhd) | Read Microsoft VHD and VHDX virtual disks: fixed, dynamic and differencing images |
| [`atlas-vmdk`](https://github.com/05Narwhal/atlas-vmdk) | Read VMware VMDK virtual disks: monolithic sparse, stream-optimized and descriptor-based images |
| [`atlas-vdi`](https://github.com/05Narwhal/atlas-vdi) | Read VirtualBox VDI virtual disks: dynamic and fixed images |
| [`atlas-luks`](https://github.com/05Narwhal/atlas-luks) | Read LUKS1 and LUKS2 encrypted volumes: keyslot unlock with PBKDF2 or Argon2, AES-XTS and AES-CBC sector decryption |
| [`atlas-bitlocker`](https://github.com/05Narwhal/atlas-bitlocker) | Read BitLocker encrypted volumes: FVE metadata, password and recovery-password unlock, AES-XTS and AES-CBC sector decryption |

Made by Julian A. Loy · [julianloy.com](https://julianloy.com) · [Documentation](https://disk-atlas.julianloy.com/docs)
## Capabilities

<!-- capabilities:luks -->
**LUKS1 and LUKS2** (layer)

| Feature | Read | Write |
|---|---|---|
| Password unlock | generated images (`release:LUKS`): cryptsetup opens the same images | - |
| Encryption | generated images (`release:LUKS`): AES-XTS and AES-CBC | - |
| Overwrite | - | generated images (`release:LUKS`): the inner filesystem is written through |
| Crash safety | - | generated images (`release:LUKS`): 4,251 cuts |
| Create new | - | not supported: making a LUKS volume is disk management, which this crate does not do |
<!-- /capabilities:luks -->
