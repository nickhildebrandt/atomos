// SPDX-License-Identifier: Apache-2.0

//! BCJ2, 7z's branch converter of four streams, alone (§7: every parser
//! boundary): bytes 0 to 2 the lengths of the call, jump and range-coded
//! streams, each taken modulo the bytes left, the main stream the rest;
//! decoded to as many bytes as the main stream and the targets can make.
//! It hands on no more than asked, and stops.
//!
//! Checksums: none.

use atomos_archive_read::sevenz::harness;

fn exercise(data: &[u8]) {
    let Some((head, mut rest)) = data.split_first_chunk::<3>() else {
        return;
    };
    let mut streams = [&[][..]; 3];
    for (stream, length) in streams.iter_mut().zip(head) {
        let length = usize::from(*length) % (rest.len() + 1);
        (*stream, rest) = rest.split_at(length);
    }
    let [call, jump, range] = streams;
    // The main stream's bytes, and a target's four for each of its own.
    let size = (rest.len() + call.len() + jump.len()) as u64;
    let (handed, _) = harness::decode_bcj2(rest, call, jump, range, size);
    assert!(handed <= size, "no more bytes than asked for");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
