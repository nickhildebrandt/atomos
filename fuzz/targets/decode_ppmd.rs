// SPDX-License-Identifier: Apache-2.0

//! PPMd variant H with RAR's range decoder, alone (§7: every parser
//! boundary): byte 0 chooses the model's order, 2 to 64, byte 1 its
//! memory, 1 to 4 MiB; the rest is the coded stream, decoded for up to
//! 50,000 symbols. Every symbol is a byte or the end, and it stops.
//!
//! Checksums: none.

use atomos_archive_read::rar::harness;

fn exercise(data: &[u8]) {
    let Some((head, coded)) = data.split_first_chunk::<2>() else {
        return;
    };
    let order = 2 + u32::from(head[0]) % 63;
    let memory = (1 + u32::from(head[1]) % 4) << 20;
    let decoded = harness::decode_ppmd(coded, order, memory, 50_000);
    assert!(decoded <= 50_000, "no more symbols than asked for");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
