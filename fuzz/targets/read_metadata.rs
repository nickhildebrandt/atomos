// SPDX-License-Identifier: Apache-2.0

//! A squashfs metadata block, from bytes nobody wrote.
//!
//! [Decision 0005] requires this by name: the reader used by the round-trip
//! test takes arbitrary bytes and must not panic. This is the part of that
//! reader which lives in the library rather than in a test fixture, and it is
//! where every table, every inode and every directory listing enters — a
//! two-byte length, a flag, and a compressed body that claims a size.
//!
//! Three things can be lied about and all three have to arrive as messages: a
//! length past the end of the stream, a length of zero, and a body that
//! decompresses to more than a block. The last is the dangerous one, because
//! answering it by allocating is how a decoder turns a small input into a
//! stopped machine.
//!
//! [Decision 0005]: ../../docs/decisions/0005-own-squashfs-writer.md
//!
//! Checksums: none: a zstd frame's content checksum is optional, and
//! squashfs's metadata carries none.

use atomos_image::squashfs::Zstd;
use atomos_image::squashfs::metadata;

/// One run: walk the stream as a reader would, until it ends or complains.
fn exercise(data: &[u8]) {
    let zstd = Zstd::default();
    let mut at = 0;
    // Bounded so that a stream of tiny blocks cannot turn one input into an
    // unbounded loop; a real image's metadata stream is far shorter than this.
    for _ in 0..4096 {
        match metadata::read(data, at, &zstd) {
            Ok((_, next)) if next > at => at = next,
            _ => return,
        }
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
        eprintln!("read_metadata: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
