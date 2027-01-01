// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BUILD-797. Technique: property. Oracle: invariant.
//!
//! A pack of one object, as the build reads the one object it fetched of a
//! repository (`atomos-git-object`'s `pack::read`; CONTRIBUTING.md 7: every
//! parser boundary), its trailer made the SHA-1 of what it closes so that
//! the reading goes past it. The first byte chooses the most the object may
//! be, up to 255 KiB; the rest is the pack. What is checked, and nothing
//! more:
//!
//! - the pack is read or refused with a refusal that says itself, never a
//!   panic, and never more than the most is written;
//! - a pack refused as another object than the one wanted -- the one
//!   refusal past the trailer -- is that object whole: its size within the
//!   most, its name Git's name of what was written.
//!
//! Checksums: the pack's SHA-1 trailer, recomputed by `closed` over the
//! input's pack before it is read. The object's name is the last thing
//! held, and needs no recomputing.

use atomos_cryptography::digest::{GitHashing, git_object_name};
use atomos_git_object::{Error, ObjectName, pack};

/// One run.
fn exercise(data: &[u8]) {
    let Some((first, rest)) = data.split_first() else {
        return;
    };
    let most = u64::from(*first) << 10;
    let pack = closed(rest);
    let mut written = Vec::new();
    let read = pack::read(
        pack.as_slice(),
        &ObjectName::new([0; 20]),
        most,
        &mut written,
    );
    assert!(
        written.len() as u64 <= most,
        "no more than the most written"
    );
    match read {
        Ok(unpacked) => assert_eq!(unpacked.size, written.len() as u64, "the object whole"),
        Err(Error::Unwanted { kind, found, .. }) => {
            let mut named = format!("{kind} {}\0", written.len()).into_bytes();
            named.extend_from_slice(&written);
            assert_eq!(
                found,
                ObjectName::new(git_object_name(&named)),
                "the object whole, named as Git names it"
            );
        }
        Err(refused) => assert!(!refused.to_string().is_empty(), "a refusal says itself"),
    }
}

/// `pack` with its last 20 bytes the SHA-1 of the bytes before them, as
/// Git closes a pack -- as it came where it is shorter.
fn closed(pack: &[u8]) -> Vec<u8> {
    let mut closed = pack.to_vec();
    if let Some(body) = closed.len().checked_sub(20) {
        let mut trailer = GitHashing::pack();
        trailer.update(&closed[..body]);
        closed[body..].copy_from_slice(&trailer.finish());
    }
    closed
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
