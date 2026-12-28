// SPDX-License-Identifier: Apache-2.0

//! PPMd variant H alone, with each range decoder that codes it -- RAR's
//! and 7z's -- (§7: every parser boundary): byte 0 chooses the model's
//! order, 2 to 64, byte 1 its memory, 1 to 4 MiB; the rest is the coded
//! stream, decoded for up to 50,000 symbols by each. Every symbol is a byte
//! or the end, and each decoder stops; 7z's hands on all 50,000 bytes or
//! refuses the stream.
//!
//! Checksums: none.

use atomos_archive_read::rar::harness;
use atomos_archive_read::sevenz::harness as sevenz;

fn exercise(data: &[u8]) {
    let Some((head, coded)) = data.split_first_chunk::<2>() else {
        return;
    };
    let order = 2 + head[0] % 63;
    let memory = (1 + u32::from(head[1]) % 4) << 20;
    let decoded = harness::decode_ppmd(coded, u32::from(order), memory, 50_000);
    assert!(decoded <= 50_000, "no more symbols than asked for");
    let (handed, refused) = sevenz::decode_ppmd(coded, order, memory, 50_000);
    assert!(handed <= 50_000, "no more bytes than asked for");
    // 7z's decoder never decodes zeros past its input's end: what it does
    // not hand on whole, it refuses.
    assert!(handed == 50_000 || refused.is_some(), "a stream short of its size is refused");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
