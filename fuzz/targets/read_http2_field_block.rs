// SPDX-License-Identifier: Apache-2.0

//! HTTP/2's field blocks (§7: every parser boundary; RFC 7541, decision
//! 0436) as a connection's HPACK decoder reads its peer's, block after
//! block with one dynamic table: the input's first byte chooses the
//! table's size, 32 bytes a step to 8,160; the rest is cut into blocks,
//! each after an octet of its length, and read in turn. Each block reads
//! to fields or is refused, never a panic; the table never takes more
//! than its size; and every block's fields, written by one encoder and read
//! by a decoder of its own, read back as themselves. The decoder is reached
//! through the `harness` feature; what it reads is representations,
//! integers bounded to five octets, Huffman-encoded strings and size
//! updates, sent by whoever sends atomos HTTP/2 frames.
//!
//! Its seeds are written by hand: RFC 7541 Appendix C.3's requests, C.4's
//! with Huffman coding, C.6's responses after a size update, evictions in a
//! table of 64 bytes, and never-indexed and not-indexed literals.
//!
//! Checksums: none.

use atomos_http::http2::harness::{Blocks, Writer};

/// One run: the blocks read in turn, each read block written and read
/// back.
fn exercise(data: &[u8]) {
    let Some((&first, mut rest)) = data.split_first() else {
        return;
    };
    let size = usize::from(first) * 32;
    let mut blocks = Blocks::new(size);
    let mut writer = Writer::default();
    let mut again = Blocks::new(4096);
    while let Some((&length, after)) = rest.split_first() {
        let (block, after) = after.split_at(usize::from(length).min(after.len()));
        rest = after;
        if let Some(fields) = blocks.read(block) {
            let written = writer.write(&fields);
            assert_eq!(again.read(&written), Some(fields));
        }
        let (held, most) = blocks.table();
        assert!(held <= most && most <= size, "{held} of {most}, set {size}");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
