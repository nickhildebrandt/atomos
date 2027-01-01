// SPDX-License-Identifier: Apache-2.0

//! Follows `h2`: `src/hpack/mod.rs`, `src/hpack/header.rs`,
//! `src/hpack/decoder.rs`; names and values as bytes judged by the layer above,
//! the refusals as sentences naming RFC 7541's sections, the size update a
//! lowered setting asks, and the static table generated from RFC 7541 Appendix
//! A are atomos's own.
//!
//! What is h2's: the module's parts, a field's size in the dynamic table and
//! the decoder's refusals.
//!
//! HPACK (RFC 7541), HTTP/2's compression of field blocks: the [`Decoder`]
//! of the blocks a peer sends, keeping its dynamic table in step with the
//! peer's encoder, and the [`Encoder`] of the blocks atomos sends, keeping
//! the peer's decoder's table.
//!
//! A field here is a name and a value as bytes. Neither the decoder nor the
//! encoder judges them -- a pseudo-header field's name, a name's case, a
//! value's characters: RFC 9113 section 8.2 is the layer above's, which
//! reads what the decoder hands it. HPACK's own faults are refused, each
//! by the rule it breaks ([`Undecodable`]), and every length is bounded by
//! the block that holds it: an integer by five octets, a string by the
//! block's end, the dynamic table by the size the setting allows.

mod decoder;
mod encoder;
#[cfg(feature = "harness")]
pub mod harness;
mod huffman;
mod static_table;
mod table;

use static_table::STATIC;

pub(crate) use decoder::Decoder;
pub(crate) use encoder::Encoder;

/// The size of a field in the dynamic table: its name's and its value's
/// octets, and 32 for an entry's overhead (RFC 7541 section 4.1).
fn size(name: &[u8], value: &[u8]) -> usize {
    32 + name.len() + value.len()
}

/// The first index of the dynamic table: the static table's 61 come before
/// it (RFC 7541 section 2.3.3).
const DYNAMIC: usize = 62;

atomos_error::error! {
    /// Why a field block does not decode: a decoding error of RFC 7541's, which
    /// HTTP/2 answers with a connection error of the type `COMPRESSION_ERROR`
    /// (RFC 9113 section 4.3), since the dynamic table can no longer be kept in
    /// step with the peer's.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Undecodable {
        /// The block ends inside a representation: an integer, a string's
        /// length or the string's octets are cut short.
        #[error("the field block ends inside a field line's representation (RFC 7541 section 6)")]
        Truncated,
        /// An integer runs past five octets, its prefix's octet among them: a
        /// value of 2^28 or more, which no index, string or table size needs.
        #[error("an integer of the field block runs past five octets (RFC 7541 section 5.1)")]
        Integer,
        /// A field line names index 0, or one past the static and the dynamic
        /// table.
        #[error(
            "a field line names index {index}, which neither the static nor the dynamic table holds (RFC 7541 section 2.3.3)"
        )]
        Index {
            /// The index named.
            index: usize,
        },
        /// A Huffman-encoded string holds the end of string, or padding longer
        /// than seven bits or not all ones.
        #[error(
            "a Huffman-encoded string holds the end of string, or padding longer than seven bits or not all ones (RFC 7541 section 5.2)"
        )]
        Huffman,
        /// A dynamic table size update after a field line of its block.
        #[error("a dynamic table size update follows a field line of its block (RFC 7541 section 4.2)")]
        LateSizeUpdate,
        /// A third dynamic table size update at a block's start, where an
        /// encoder signals two at most: the smallest size since the last block,
        /// then the last.
        #[error(
            "a field block begins with more than two dynamic table size updates (RFC 7541 section 4.2)"
        )]
        SizeUpdates,
        /// A dynamic table size update above what `SETTINGS_HEADER_TABLE_SIZE`
        /// allows.
        #[error(
            "a dynamic table size update names {size} bytes, above the {limit} SETTINGS_HEADER_TABLE_SIZE allows (RFC 7541 section 6.3)"
        )]
        SizeAbove {
            /// The size the update names.
            size: usize,
            /// The most it may name.
            limit: usize,
        },
        /// A block that does not begin with the dynamic table size update a
        /// lowered `SETTINGS_HEADER_TABLE_SIZE` asks of the first block after it.
        #[error(
            "the field block does not begin with the dynamic table size update a lowered SETTINGS_HEADER_TABLE_SIZE asks (RFC 7541 section 4.2)"
        )]
        SizeUpdateMissing,
    }
}

#[cfg(test)]
mod tests;
