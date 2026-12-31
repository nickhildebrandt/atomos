// SPDX-License-Identifier: Apache-2.0

//! What an image says it is (decision 0078, amended 2026-12-23; §7: every
//! parser boundary): its `os-release`, which the build writes into the image
//! and so into its UKI's signed `.osrel`, read as the machine reads the
//! version it runs and as the writer holds an update's UKI to its manifest.
//! Whatever the text, the reader says what it reads or nothing -- never a
//! crash: a version it says is written as a version is, a declaration is a
//! SHA-256, and both, written again as the build writes them, read back the
//! same.
//!
//! Checksums: the SHA-256 the signed manifest names for an update's UKI,
//! held before its `.osrel` is read; the reader behind it called directly,
//! `read`.

use atomos_boot_disk::slot::VERSION;
use atomos_update::release::Stated;

/// One run: read the text, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let stated = Stated::read(text);
    let mut written = String::new();
    if let Some(version) = &stated.version {
        assert!(atomos_update_interface::is_version(version), "{version:?}");
        written.push_str(&format!("{VERSION}={version}\n"));
    }
    if let Some(declaration) = &stated.declaration {
        let digest = atomos_hexadecimal::encode(declaration);
        assert_eq!(digest.len(), 64, "{digest}");
        written.push_str(&format!("{}={digest}\n", atomos_brake::declaration::FIELD));
    }
    assert_eq!(Stated::read(&written), stated);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
