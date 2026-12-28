// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The fuzz target's way into HPACK's decoder and encoder
//! (`read_http2_field_block`), which a connection reaches only through its
//! frames: behind the feature `harness`, which no program enables
//! (CONTRIBUTING section 7, as `atomos-archive-read`'s harness). Fields are
//! handed out owned, so that a target can hold what one decoder read to
//! what another reads back.

use super::{Decoder, Encoder};

/// A field: its name's octets and its value's.
pub type Field = (Vec<u8>, Vec<u8>);

/// Field blocks read in turn by one decoder, as a connection reads its
/// peer's.
#[derive(Debug)]
pub struct Blocks {
    decoder: Decoder,
}

/// Field blocks written in turn by one encoder, as a connection writes
/// them, for a peer whose table holds 4096 bytes.
#[derive(Debug)]
pub struct Writer {
    encoder: Encoder,
}

impl Blocks {
    /// A reader whose dynamic table holds at most `size` bytes.
    #[must_use]
    pub fn new(size: usize) -> Self {
        Self {
            decoder: Decoder::new(size),
        }
    }

    /// The fields of `block`, read after the blocks before it; none where
    /// it is refused.
    pub fn read(&mut self, block: &[u8]) -> Option<Vec<Field>> {
        let mut fields = Vec::new();
        self.decoder
            .decode(block, |name, value| {
                fields.push((name.to_vec(), value.to_vec()));
            })
            .ok()
            .map(|()| fields)
    }

    /// The bytes the dynamic table's entries take, and the most they may.
    #[must_use]
    pub fn table(&self) -> (usize, usize) {
        self.decoder.bounds()
    }
}

impl Default for Writer {
    fn default() -> Self {
        Self {
            encoder: Encoder::new(),
        }
    }
}

impl Writer {
    /// `fields` written as the next field block.
    pub fn write(&mut self, fields: &[Field]) -> Vec<u8> {
        let mut out = Vec::new();
        self.encoder.encode(
            fields
                .iter()
                .map(|(name, value)| (name.as_slice(), value.as_slice())),
            &mut out,
        );
        out
    }
}

#[cfg(test)]
mod tests {
    use super::{Blocks, Writer};

    // State transition: a field written and read back, a refused block,
    // the table's bounds after each.
    #[test]
    fn the_harness_reads_back_what_it_writes() {
        let fields = vec![(b"x-name".to_vec(), b"value".to_vec())];
        let mut writer = Writer::default();
        let mut blocks = Blocks::new(4096);
        assert_eq!(blocks.read(&writer.write(&fields)), Some(fields));
        assert_eq!(blocks.table(), (32 + 6 + 5, 4096));
        assert_eq!(blocks.read(&[0x80]), None);
    }
}
