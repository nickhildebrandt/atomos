// SPDX-License-Identifier: Apache-2.0

//! A release's manifest of Rust's toolchain, `channel-rust-<version>.toml`,
//! as the build of the image programs reads it once its signature held
//! (§7: every parser boundary): the release it is of, and the address and
//! SHA-256 of each component of a toolchain for the GNU target.
//!
//! The reader answers or refuses, never panics, and stops; what it answers
//! is a release by its whole version and, for each component, an address
//! without white space and a hash of sixty-four digits -- what the build
//! fetches by and holds the bytes to. A seed is a manifest as the Rust
//! project writes one, cut to the parts read, and one of a channel that is
//! no release.
//!
//! Checksums: none.

fn exercise(data: &[u8]) {
    let Ok(manifest) = atomos_engine::programs::toolchain::read(data) else {
        return;
    };
    assert!(
        manifest.version.split('.').count() == 3,
        "a release that is not three numbers"
    );
    for component in manifest.components.values() {
        assert!(
            component.sha256.len() == 64 && !component.url.contains(char::is_whitespace),
            "a component read that cannot be fetched and held"
        );
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_rust_manifest: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
