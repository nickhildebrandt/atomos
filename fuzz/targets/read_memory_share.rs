// SPDX-License-Identifier: Apache-2.0

//! A share of the machine's memory as the image carries it for one of the
//! kernel's tables -- the ARC's most, `/etc/atomos/zfs-arc-share`
//! (decision 0054), and the connection table's size,
//! `/etc/atomos/connection-share` (measurement 0097) -- as
//! `atomos_hardware::memory::Share::read` reads it on the machine at every
//! start (§7: every parser boundary): lines of comment and the one number,
//! from 1 to 100. The build writes it from the project's file, which is
//! anyone's who commits to it.
//!
//! A share read is from 1 to 100 per cent, and it is written again by its
//! one writer, `Share::written`, after the input itself as the comment --
//! every line of it made a line of comment -- and after none, each reading
//! back as the same share; a refusal names what the file holds, or a line
//! of it. Its seeds are the ARC's file and the connection table's as the
//! build writes them, a share said twice, none, one past all, a word, and
//! a comment alone.
//!
//! Checksums: none.

use atomos_hardware::memory::Share;

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match Share::read(text) {
        Ok(share) => {
            assert!(
                (1..=100).contains(&share.percent()),
                "a share of {} per cent",
                share.percent()
            );
            assert_eq!(
                share.written(""),
                format!("{}\n", share.percent()),
                "a share written alone that is not its number"
            );
            for comment in ["", text] {
                assert_eq!(
                    Share::read(&share.written(comment)).ok(),
                    Some(share),
                    "a share written again that reads as another"
                );
            }
        }
        Err(unshared) => {
            assert!(
                text.contains(&unshared.0),
                "a refusal of what the file does not hold: {unshared}"
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
