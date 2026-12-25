// SPDX-License-Identifier: Apache-2.0

//! A tar archive, as the layer reader, the package reader, the rescue shell
//! and the Archive Manager read one, before gzip or xz is in front of it
//! (§7: every parser boundary): what a registry, Debian's archive or a file
//! somebody opens holds, under the decompression -- ustar, pax and GNU's,
//! sparse files in each of their forms.
//!
//! Every member and its contents, as far as they go: the reader answers or
//! refuses, never panics, and stops.
//!
//! Checksums: the checksum of every header block, its own field counted as
//! spaces.

use atomos_archive_read::tar::Reader;

fn exercise(data: &[u8]) {
    let mut reader = Reader::new(data);
    // A member is at least a block of the input, so there are never more of
    // them than that: a reader that handed one over without reading would be
    // caught here as a loop.
    for _ in 0..=data.len() / 512 {
        match reader.next_member() {
            Ok(Some(_)) => {
                let _ = reader.contents(1 << 20);
            }
            Ok(None) | Err(_) => return,
        }
    }
    panic!("more members than the input has blocks");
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
        eprintln!("read_tar: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
