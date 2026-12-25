// SPDX-License-Identifier: Apache-2.0

//! What an image says it is (decision 0078, amended 2026-12-23; §7: every
//! parser boundary): its `os-release`, which the build writes into the image
//! and so into its UKI's signed `.osrel`, read as the machine reads the
//! version it runs and as the writer holds an update's UKI to its manifest.
//! Whatever the text, the reader says what it reads or nothing -- never a
//! crash: a version it says is written as a version is, a declaration is a
//! SHA-256, and both, written again as the build writes them, read back the
//! same.

use std::io::Read as _;

use atomos_init::slot::VERSION;
use atomos_update::release::Stated;

/// One run: read the text, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let stated = Stated::read(text);
    let mut written = String::new();
    if let Some(version) = &stated.version {
        assert!(atomos_update::manifest::is_version(version), "{version:?}");
        written.push_str(&format!("{VERSION}={version}\n"));
    }
    if let Some(declaration) = &stated.declaration {
        let digest = atomos_hexadecimal::encode(declaration);
        assert_eq!(digest.len(), 64, "{digest}");
        written.push_str(&format!("{}={digest}\n", atomos_brake::declaration::FIELD));
    }
    assert_eq!(Stated::read(&written), stated);
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_os_release: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
