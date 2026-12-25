// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.
//! What this crate can do, as data (Y5 A1). The README table is generated from it;
//! `tests/capabilities.rs` fails when the two drift apart.

use atlas_fs_core::capability::{Capabilities, Cell, Feature as F, Kind, Level as L};

const LUKS_READ: &[Cell] = &[
    Cell::new(F::Password, L::GeneratedImages)
        .proof("release:LUKS")
        .note("cryptsetup opens the same images"),
    Cell::new(F::Encryption, L::GeneratedImages)
        .proof("release:LUKS")
        .note("AES-XTS and AES-CBC"),
];

const LUKS_WRITE: &[Cell] = &[
    Cell::new(F::Overwrite, L::GeneratedImages)
        .proof("release:LUKS")
        .note("the inner filesystem is written through"),
    Cell::new(F::CrashSafety, L::GeneratedImages)
        .proof("release:LUKS")
        .note("4,251 cuts"),
    Cell::new(F::CreateNew, L::NotSupported)
        .note("making a LUKS volume is disk management, which this crate does not do"),
];

/// What this crate reads and writes, per feature, and how each is known.
pub const CAPABILITIES: &[Capabilities] = &[Capabilities::new(
    "luks",
    "LUKS1 and LUKS2",
    Kind::Layer,
    LUKS_READ,
    LUKS_WRITE,
)
.crate_name("atlas-luks")];
