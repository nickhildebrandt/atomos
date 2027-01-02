// SPDX-License-Identifier: Apache-2.0

//! A crate's `.cargo_vcs_info.json` as `atomos_cargo::packaged` reads it
//! (CONTRIBUTING.md 7: every parser boundary): the file a crate's publisher
//! wrote, which names the commit the build facility holds the crate to
//! (`atomos_engine::tagged`) and the upstream watch follows. What is
//! checked, and nothing more:
//!
//! - any bytes are read or refused without a panic, and the same each
//!   time;
//! - a file read names a commit as git names one, forty lower-case
//!   hexadecimal digits, so that nothing else reaches the comparison as a
//!   commit's name;
//! - a file read is read again, the same, from the form cargo writes of
//!   what it says, `dirty` written only where it holds.
//!
//! Its seeds are libc 0.2.172's file, as crates.io serves the crate, one
//! of a crate packaged below its repository's top from a working tree with
//! changes, and one naming its commit twice, which is refused.
//!
//! Verifies: M24.116. Technique: fuzz. Oracle: invariant.
//!
//! Checksums: none.

use atomos_cargo::packaged::read;

/// One run.
fn exercise(data: &[u8]) {
    let first = read(data);
    assert_eq!(
        first.as_ref().map_err(ToString::to_string),
        read(data).as_ref().map_err(ToString::to_string),
        "read, or refused, the same each time"
    );
    let Ok(packaged) = first else {
        return;
    };
    assert!(
        packaged.commit.len() == 40
            && packaged
                .commit
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "{:?} is a commit's name",
        packaged.commit
    );
    // As cargo writes it: `dirty` only where it holds.
    let git = if packaged.dirty {
        atomos_json::json!({ "sha1": packaged.commit, "dirty": true })
    } else {
        atomos_json::json!({ "sha1": packaged.commit })
    };
    let written =
        atomos_json::json!({ "git": git, "path_in_vcs": packaged.path_in_vcs }).to_string();
    assert_eq!(
        read(written.as_bytes()).ok(),
        Some(packaged),
        "read again, the same, from cargo's form"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
