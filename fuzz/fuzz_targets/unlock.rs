// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Fuzzes opening a LUKS volume and unlocking it with a fixed password under small cost caps (a
//! header that asks for a huge key derivation is refused, as the real caps refuse the larger
//! ones), then reading the plain volume at a few offsets.

#![no_main]

use std::sync::Arc;

use atlas_fs_core::io::block::{BlockSource, MemSource};
use atlas_luks::luks::{Limits, open_with_limits};
use libfuzzer_sys::fuzz_target;

const LIMITS: Limits = Limits {
    pbkdf2_iterations: 20_000,
    pbkdf2_total: 100_000,
    argon2_memory_kib: 16 * 1024,
    argon2_time: 6,
    argon2_cpus: 4,
    argon2_total: 6 * 16 * 1024,
};

fuzz_target!(|data: &[u8]| {
    let source: Arc<dyn BlockSource> = Arc::new(MemSource::new(data));
    let Ok(volume) = open_with_limits(source, LIMITS) else {
        return;
    };
    let Ok(plain) = volume.unlock_source("atlas-test") else {
        return;
    };
    let len = plain.len();
    let mut buf = [0u8; 512];
    for at in [0, len / 3, len.saturating_sub(512)] {
        let _ = plain.read_at(at, &mut buf);
    }
});
