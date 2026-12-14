# Changelog

## 26.1.1-a

- Version moves to 26.1.1-a with the rest of the atlas crates (no licence change: MIT OR Apache-2.0).
- `SectorCipher::encrypt_sector` and `Xts::encrypt_with_tweak` are public (they were test-only): the exact inverses of the decrypting calls, for writers such as `atlas-bitlocker`.

## 26.0.2-a

Crate metadata: the documentation link now points to https://disk-atlas.julianloy.com/docs and the homepage field is removed. No code changes.

## 26.0.1-a

New version scheme (26.MAJOR.MINOR-a|b|s: year, major, minor, alpha, beta or stable). No code changes. Replaces 0.1.0, which is yanked.

## 0.1.0

- Initial release, extracted from Disk Atlas.
