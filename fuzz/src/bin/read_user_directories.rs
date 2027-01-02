// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-DIRECTORIES-5, REQ-DIRECTORIES-6, REQ-DIRECTORIES-7. Technique: fuzz. Oracle: invariant.
//! A person's `user-dirs.dirs`, read by `atomos-directories` as the user
//! directories of xdg-user-dirs -- a file xdg-user-dirs-update writes and
//! the person, or a program of theirs, may edit (§7: every parser
//! boundary; roadmap M22.621). The reading ends in the paths the file
//! names and the lines it refuses, or in the whole file refused past its
//! bound, never in a panic; every path read is absolute, every refusal
//! names a line of the file in order, and a line put before the file
//! moves its refusals one line on and changes no path.
//!
//! Checksums: none.

use std::path::Path;

use atomos_directories::user::{self, BOUND, Directory};

/// One run: the input read with a home, its paths and refusals held to
/// their invariants, and read again behind a blank line.
fn exercise(data: &[u8]) {
    let home = Path::new("/home/ada");
    let Ok(read) = user::read(data, home) else {
        assert!(
            data.len() > BOUND,
            "only a file past the bound is refused whole"
        );
        return;
    };
    assert!(
        data.len() <= BOUND,
        "a file past the bound is refused whole"
    );
    let lines = data.split(|byte| *byte == b'\n').count();
    for directory in Directory::ALL {
        assert!(
            read.get(directory).is_none_or(Path::is_absolute),
            "every path read is absolute"
        );
    }
    assert!(
        read.refusals()
            .windows(2)
            .all(|pair| pair[0].line < pair[1].line),
        "the refusals are in the file's order, one a line"
    );
    assert!(
        read.refusals()
            .iter()
            .all(|refusal| (1..=lines).contains(&refusal.line)),
        "every refusal names a line of the file"
    );
    if data.len() < BOUND {
        let behind = user::read(&[b"\n", data].concat(), home)
            .expect("a file one byte longer, within the bound");
        for directory in Directory::ALL {
            assert_eq!(
                behind.get(directory),
                read.get(directory),
                "a line before the file changes no path"
            );
        }
        assert!(
            behind
                .refusals()
                .iter()
                .map(|refusal| refusal.line)
                .eq(read.refusals().iter().map(|refusal| refusal.line + 1)),
            "a line before the file moves every refusal one line on"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
