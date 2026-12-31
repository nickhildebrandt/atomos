// SPDX-License-Identifier: Apache-2.0

//! Follows `h2`: `src/hpack/encoder.rs`; fields as names and values of bytes
//! written straight after the caller's block, with no buffer of the encoder's
//! own, and a field's sensitivity judged by its name are atomos's own.
//!
//! What is h2's: the encoder -- its representations, its strings always
//! Huffman-encoded, its size updates, the smallest and the last, the table
//! capped at 4096 bytes -- and its tests.
//!
//! The encoder of the field blocks atomos sends (RFC 7541 sections 2 and
//! 6). Each field is written as an index where a table holds it whole, as
//! a literal with the name's index where a table holds the name, and is
//! inserted into the dynamic table where it is worth keeping (`table`
//! decides). Every string is Huffman-encoded.
//!
//! The peer's decoder's table is 4096 bytes until its
//! `SETTINGS_HEADER_TABLE_SIZE` says otherwise, and the encoder keeps it
//! at 4096 at most, whatever the peer allows: a larger table holds more of
//! what was sent for a peer to keep, and gains little. A change is written
//! at the next block's start as a dynamic table size update -- two where
//! the size fell and rose again, the smallest first, as RFC 7541 section
//! 4.2 asks.

use super::huffman;
use super::table::{self, Index, Table};

/// The table's initial size (RFC 7541 section 4.2, RFC 9113 section 6.5.2),
/// and the most the encoder keeps (h2 0.4.17's cap).
const DEFAULT_SIZE: usize = 4096;

/// The size updates the next block begins with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SizeUpdate {
    /// One: the size.
    One(usize),
    /// Two: the smallest since the last block, then the last.
    Two(usize, usize),
}

/// Encodes field blocks, keeping the peer's dynamic table.
#[derive(Debug)]
pub(crate) struct Encoder {
    table: Table,
    /// The most the table is kept at, whatever the peer allows.
    max_allowed: usize,
    size_update: Option<SizeUpdate>,
}

impl Encoder {
    /// An encoder for a peer whose table holds 4096 bytes, RFC 7541's
    /// initial size.
    pub(crate) fn new() -> Self {
        Self {
            table: Table::new(DEFAULT_SIZE),
            max_allowed: DEFAULT_SIZE,
            size_update: None,
        }
    }

    /// The peer's `SETTINGS_HEADER_TABLE_SIZE`: the table follows it,
    /// capped at 4096 bytes, and the next block begins with the size
    /// update -- the smallest since the last block and the last, where
    /// they differ and the table held more than the smallest.
    pub(crate) fn resize(&mut self, size: usize) {
        let size = size.min(self.max_allowed);
        self.size_update = match self.size_update {
            Some(SizeUpdate::One(old)) if size > old && old <= self.table.max_size() => {
                Some(SizeUpdate::Two(old, size))
            }
            Some(SizeUpdate::Two(smallest, _)) if size >= smallest => {
                Some(SizeUpdate::Two(smallest, size))
            }
            None if size == self.table.max_size() => None,
            _ => Some(SizeUpdate::One(size)),
        };
    }

    /// Its dynamic table's size, as RFC 7541 section 4.1 counts it, and
    /// the bytes its table's index and list of entries hold allocated.
    pub(crate) fn held(&self) -> (usize, usize) {
        (self.table.size(), self.table.storage())
    }

    /// One field block of `fields` written after what `out` holds, with no
    /// frame's header: the codec frames it. The caller gives every name in
    /// lower case and the pseudo-header fields first (RFC 9113 sections
    /// 8.2.1 and 8.3).
    pub(crate) fn encode<'a>(
        &mut self,
        fields: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
        out: &mut Vec<u8>,
    ) {
        match self.size_update.take() {
            Some(SizeUpdate::One(size)) => {
                self.table.resize(size);
                integer(size, 5, 0b0010_0000, out);
            }
            Some(SizeUpdate::Two(smallest, last)) => {
                self.table.resize(smallest);
                self.table.resize(last);
                integer(smallest, 5, 0b0010_0000, out);
                integer(last, 5, 0b0010_0000, out);
            }
            None => {}
        }
        for (name, value) in fields {
            let sensitive = table::never_indexed(name, value);
            match self.table.index(name, value, sensitive) {
                Index::Indexed(index) => integer(index, 7, 0b1000_0000, out),
                Index::Name(index, sensitive) => {
                    integer(index, 4, u8::from(sensitive) << 4, out);
                    string(value, out);
                }
                Index::Inserted => {
                    out.push(0b0100_0000);
                    string(name, out);
                    string(value, out);
                }
                Index::InsertedValue(index) => {
                    integer(index, 6, 0b0100_0000, out);
                    string(value, out);
                }
                Index::NotIndexed(sensitive) => {
                    out.push(u8::from(sensitive) << 4);
                    string(name, out);
                    string(value, out);
                }
            }
        }
    }
}

/// `text` written as a Huffman-encoded string: its length, then its code
/// (RFC 7541 section 5.2). The code is written first after a place for its
/// length's octet, and moved on where its length takes more.
fn string(text: &[u8], out: &mut Vec<u8>) {
    let at = out.len();
    out.push(0);
    huffman::encode(text, out);
    let length = out.len() - at - 1;
    let (head, written) = integer_octets(length, 7, 0b1000_0000);
    if written > 1 {
        out.extend_from_slice(&head[1..written]);
        out.copy_within(at + 1..at + 1 + length, at + written);
    }
    out[at..at + written].copy_from_slice(&head[..written]);
}

/// `value` written as an integer of a `prefix` of bits (RFC 7541 section
/// 5.1), the octet's other bits `first`.
fn integer(value: usize, prefix: u32, first: u8, out: &mut Vec<u8>) {
    let (octets, written) = integer_octets(value, prefix, first);
    out.extend_from_slice(&octets[..written]);
}

/// `value`'s octets as an integer of a `prefix` of bits, and how many
/// there are: eleven hold any value of 64 bits.
fn integer_octets(mut value: usize, prefix: u32, first: u8) -> ([u8; 11], usize) {
    let mut octets = [0; 11];
    let low = (1 << prefix) - 1;
    if value < low {
        octets[0] = first | value.to_le_bytes()[0];
        return (octets, 1);
    }
    octets[0] = first | low.to_le_bytes()[0];
    value -= low;
    let mut written = 1;
    while value >= 128 {
        octets[written] = 0b1000_0000 | value.to_le_bytes()[0];
        written += 1;
        value >>= 7;
    }
    octets[written] = value.to_le_bytes()[0];
    (octets, written + 1)
}

#[cfg(test)]
impl Encoder {
    /// An encoder whose table holds `size` bytes with no size update said,
    /// as though the peer's decoder had always held that many (h2's
    /// `Encoder::new(size, 0)`).
    pub(super) fn with_size(size: usize) -> Self {
        Self {
            table: Table::new(size.min(DEFAULT_SIZE)),
            max_allowed: DEFAULT_SIZE,
            size_update: None,
        }
    }

    /// The table, to count its entries and size.
    pub(super) fn table(&self) -> &Table {
        &self.table
    }
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_SIZE, Encoder, SizeUpdate, integer};
    use crate::http2::hpack::huffman;

    /// One block of `fields`, as `encoder` writes it.
    fn block(encoder: &mut Encoder, fields: &[(&str, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        encoder.encode(
            fields
                .iter()
                .map(|(name, value)| (name.as_bytes(), value.as_bytes())),
            &mut out,
        );
        out
    }

    /// A Huffman-encoded string's text.
    fn text(src: &[u8]) -> String {
        let mut out = Vec::new();
        huffman::decode(src, &mut out).expect("a Huffman-encoded string");
        String::from_utf8(out).expect("text")
    }

    /// The table's entries.
    fn entries(encoder: &Encoder) -> usize {
        encoder.table().entries()
    }

    // Ports h2 0.4.21: src/hpack/encoder.rs test_encode_method_get
    // Ports h2 0.4.21: src/hpack/encoder.rs test_encode_method_post
    // Partition of the static table's whole fields: GET and POST, each its
    // index.
    #[test]
    fn a_method_the_static_table_holds_is_its_index() {
        let mut encoder = Encoder::new();
        assert_eq!(block(&mut encoder, &[(":method", "GET")]), [0x80 | 2]);
        assert_eq!(block(&mut encoder, &[(":method", "POST")]), [0x80 | 3]);
        assert_eq!(entries(&encoder), 0);
    }

    // Ports h2 0.4.21: src/hpack/encoder.rs test_encode_method_patch
    // State transition: a method the static table names but not whole is
    // inserted, then an index into the dynamic table.
    #[test]
    fn another_method_is_inserted_then_indexed() {
        let mut encoder = Encoder::new();
        let first = block(&mut encoder, &[(":method", "PATCH")]);
        assert_eq!(first[..2], [0b0100_0000 | 2, 0x80 | 5]);
        assert_eq!(text(&first[2..7]), "PATCH");
        assert_eq!(entries(&encoder), 1);
        assert_eq!(block(&mut encoder, &[(":method", "PATCH")]), [0x80 + 62]);
    }

    // Ports h2 0.4.21: src/hpack/encoder.rs test_encode_indexed_name_literal_value
    // Partition: a static name with a new value, and again with another --
    // each inserted with the name's index.
    #[test]
    fn a_static_name_s_new_values_are_inserted_by_its_index() {
        let mut encoder = Encoder::new();
        let first = block(&mut encoder, &[("content-language", "foo")]);
        assert_eq!(first[..2], [0b0100_0000 + 27, 0x80 | 2]);
        assert_eq!(text(&first[2..4]), "foo");
        let second = block(&mut encoder, &[("content-language", "bar")]);
        assert_eq!(second[..2], [0b0100_0000 + 27, 0x80 | 3]);
        assert_eq!(text(&second[2..5]), "bar");
    }

    // Ports h2 0.4.21: src/hpack/encoder.rs test_repeated_headers_are_indexed
    // State transition: a new name inserted literally, then indexed.
    #[test]
    fn a_field_repeated_is_indexed() {
        let mut encoder = Encoder::new();
        let first = block(&mut encoder, &[("foo", "hello")]);
        assert_eq!(first[..2], [0b0100_0000, 0x80 | 2]);
        assert_eq!(text(&first[2..4]), "foo");
        assert_eq!(first[4], 0x80 | 4);
        assert_eq!(text(&first[5..]), "hello");
        assert_eq!(first.len(), 9);
        assert_eq!(entries(&encoder), 1);
        assert_eq!(block(&mut encoder, &[("foo", "hello")]), [0x80 + 62]);
        assert_eq!(entries(&encoder), 1);
    }

    // Ports h2 0.4.21: src/hpack/encoder.rs test_evicting_headers
    // Boundary: the table filled to its 4096 bytes exactly by 64 fields of
    // 64, each found; the 65th evicts the oldest, and the rest are found
    // at their indices.
    #[test]
    fn a_full_table_evicts_its_oldest_field() {
        let mut encoder = Encoder::new();
        for number in 0..64 {
            let key = format!("x-hello-world-{number:02}");
            let first = block(&mut encoder, &[(&key, &key)]);
            assert_eq!(first[..2], [0b0100_0000, 0x80 + 12]);
            assert_eq!(text(&first[2..14]), key);
            assert_eq!(first[14], 0x80 + 12);
            assert_eq!(text(&first[15..]), key);
            assert_eq!(first.len(), 27);
            assert_eq!(block(&mut encoder, &[(&key, &key)])[0] & 0x80, 0x80);
        }
        assert_eq!((encoder.table().size(), entries(&encoder)), (4096, 64));
        for number in 0..64 {
            let key = format!("x-hello-world-{number:02}");
            assert_eq!(block(&mut encoder, &[(&key, &key)])[0] & 0x80, 0x80);
        }
        let key = "x-hello-world-64";
        let first = block(&mut encoder, &[(key, key)]);
        assert_eq!(first[..2], [0b0100_0000, 0x80 + 12]);
        assert_eq!(text(&first[2..14]), key);
        assert_eq!(first[14], 0x80 + 12);
        assert_eq!(text(&first[15..]), key);
        assert_eq!(first.len(), 27);
        assert_eq!(entries(&encoder), 64);
        for number in 1..65_u8 {
            let key = format!("x-hello-world-{number:02}");
            assert_eq!(
                block(&mut encoder, &[(&key, &key)]),
                [0x80 | (61 + (65 - number))]
            );
        }
    }

    // Ports h2 0.4.21: src/hpack/encoder.rs test_large_headers_are_not_indexed
    // Boundary: a field of more than three quarters of the table is not
    // inserted.
    #[test]
    fn a_field_of_most_of_the_table_is_not_inserted() {
        let mut encoder = Encoder::with_size(128);
        // h2's name is lower-cased by its type; the caller gives it so here.
        let key = "hello-world-hello-world-HELLO-zzz";
        let name = key.to_ascii_lowercase();
        assert_eq!(block(&mut encoder, &[(&name, key)])[..2], [0, 0x80 + 25]);
        assert_eq!((entries(&encoder), encoder.table().size()), (0, 0));
    }

    // Ports h2 0.4.21: src/hpack/encoder.rs test_sensitive_headers_are_never_indexed
    // Decision table of sensitivity by name: authorization, always; a
    // name of no credential, never -- the parts of h2's test that mark a
    // field of any name sensitive do not apply, as a field carries no mark
    // here.
    #[test]
    fn credentials_are_never_indexed_literals() {
        let mut encoder = Encoder::new();
        let credentials = block(&mut encoder, &[("authorization", "12345")]);
        assert_eq!(credentials[..3], [0b0001_1111, 8, 0x80 | 4]);
        assert_eq!(text(&credentials[3..]), "12345");
        let password = block(&mut encoder, &[("my-password", "12345")]);
        assert_eq!(password[0], 0b0100_0000);
        assert_eq!(entries(&encoder), 1);
    }

    // Ports h2 0.4.21: src/hpack/encoder.rs test_sensitive_exact_dynamic_match_is_never_indexed
    // Decision table of the fields judged by name: proxy-authorization and
    // set-cookie always, a cookie under twenty bytes; each a never-indexed
    // literal however often it is sent, the table untouched -- the dynamic
    // match h2's test sets up cannot arise, as no such field is ever
    // inserted; a cookie of twenty bytes or more a literal without
    // indexing, as nghttp2 writes it.
    #[test]
    fn a_sensitive_field_sent_again_is_never_indexed() {
        let mut encoder = Encoder::new();
        for _ in 0..2 {
            let proxy = block(&mut encoder, &[("proxy-authorization", "same-value")]);
            assert_eq!(proxy[..2], [0b0001_1111, 49 - 15]);
            assert_eq!(text(&proxy[3..]), "same-value");
            let session = block(&mut encoder, &[("set-cookie", "id=1")]);
            assert_eq!(session[..2], [0b0001_1111, 55 - 15]);
            let short = block(&mut encoder, &[("cookie", "nineteen-bytes-long")]);
            assert_eq!(short[..2], [0b0001_1111, 32 - 15]);
            let long = block(&mut encoder, &[("cookie", "twenty-bytes-is-long")]);
            assert_eq!(long[..2], [0b0000_1111, 32 - 15]);
        }
        assert_eq!(entries(&encoder), 0);
    }

    // Ports h2 0.4.21: src/hpack/encoder.rs test_content_length_value_not_indexed
    // Partition: a name whose value is never worth an entry.
    #[test]
    fn a_content_length_is_never_inserted() {
        let mut encoder = Encoder::new();
        let length = block(&mut encoder, &[("content-length", "1234")]);
        assert_eq!(length[..3], [15, 13, 0x80 | 3]);
        assert_eq!(text(&length[3..]), "1234");
        assert_eq!(length.len(), 6);
        assert_eq!(entries(&encoder), 0);
    }

    // Ports h2 0.4.21: src/hpack/encoder.rs test_encoding_headers_with_same_name
    // State transition: a name's second value inserted by the first's
    // index, and both found again at theirs.
    #[test]
    fn two_values_of_one_name_are_each_indexed() {
        let mut encoder = Encoder::new();
        let _ = block(&mut encoder, &[("hello", "one")]);
        let two = block(&mut encoder, &[("hello", "two")]);
        assert_eq!(two[..2], [0x40 + 62, 0x80 | 3]);
        assert_eq!(text(&two[2..]), "two");
        assert_eq!(two.len(), 5);
        assert_eq!(block(&mut encoder, &[("hello", "one")]), [0x80 + 63]);
        assert_eq!(block(&mut encoder, &[("hello", "two")]), [0x80 + 62]);
    }

    // Ports h2 0.4.21: src/hpack/encoder.rs test_evicting_headers_when_multiple_of_same_name_are_in_table
    // Boundary: a table of two entries; the third evicts the first, whose
    // name it is written by, and is found again.
    #[test]
    fn a_field_inserted_by_the_name_it_evicts_is_found() {
        let mut encoder = Encoder::with_size(76);
        let _ = block(&mut encoder, &[("foo", "bar")]);
        assert_eq!(entries(&encoder), 1);
        let _ = block(&mut encoder, &[("bar", "foo")]);
        assert_eq!(entries(&encoder), 2);
        let third = block(&mut encoder, &[("foo", "baz")]);
        assert_eq!(third[..3], [0x40 + 63, 0, 0x80 | 3]);
        assert_eq!(entries(&encoder), 2);
        assert_eq!(block(&mut encoder, &[("foo", "baz")]), [0x80 + 62]);
        assert_eq!(entries(&encoder), 2);
    }

    // Ports h2 0.4.21: src/hpack/encoder.rs test_max_size_zero
    // Boundary: a table of no bytes -- the static table alone.
    #[test]
    fn a_table_of_nothing_writes_literals() {
        let mut encoder = Encoder::with_size(0);
        assert_eq!(block(&mut encoder, &[(":method", "GET")]), [0x80 | 2]);
        let foo = block(&mut encoder, &[("foo", "bar")]);
        assert_eq!(foo[..2], [0, 0x80 | 2]);
        assert_eq!(text(&foo[2..4]), "foo");
        assert_eq!(foo[4], 0x80 | 3);
        assert_eq!(text(&foo[5..8]), "bar");
        let chunked = block(&mut encoder, &[("transfer-encoding", "chunked")]);
        assert_eq!(chunked[..3], [15, 42, 0x80 | 6]);
        assert_eq!(text(&chunked[3..]), "chunked");
        assert_eq!(entries(&encoder), 0);
    }

    // Ports h2 0.4.21: src/hpack/encoder.rs test_update_max_size_combos
    // State transition of the pending size updates: none, one, two, the
    // smallest kept, a new smallest replacing both.
    #[test]
    fn the_size_updates_keep_the_smallest_and_the_last() {
        let mut encoder = Encoder::new();
        assert_eq!(encoder.table().max_size(), 4096);
        encoder.resize(4096);
        assert_eq!(encoder.size_update, None);
        encoder.resize(0);
        assert_eq!(encoder.size_update, Some(SizeUpdate::One(0)));
        encoder.resize(100);
        assert_eq!(encoder.size_update, Some(SizeUpdate::Two(0, 100)));
        assert_eq!(block(&mut encoder, &[]), [0x20, 0x3f, 69]);
        assert_eq!(encoder.table().max_size(), 100);

        let mut encoder = Encoder::new();
        encoder.max_allowed = 8000;
        encoder.resize(8000);
        assert_eq!(encoder.size_update, Some(SizeUpdate::One(8000)));
        encoder.resize(100);
        assert_eq!(encoder.size_update, Some(SizeUpdate::One(100)));
        encoder.resize(8000);
        assert_eq!(encoder.size_update, Some(SizeUpdate::Two(100, 8000)));
        encoder.resize(4000);
        assert_eq!(encoder.size_update, Some(SizeUpdate::Two(100, 4000)));
        encoder.resize(50);
        assert_eq!(encoder.size_update, Some(SizeUpdate::One(50)));
    }

    // Ports h2 0.4.21: src/hpack/encoder.rs test_resizing_table
    // State transition: shrunk to a byte the table empties, a field is
    // then a literal; grown it inserts again; shrunk to nothing.
    #[test]
    fn a_resized_table_writes_its_size_update_first() {
        let mut encoder = Encoder::new();
        let _ = block(&mut encoder, &[("foo", "bar")]);
        encoder.resize(1);
        assert_eq!(entries(&encoder), 1);
        assert_eq!(
            block(&mut encoder, &[(":method", "GET")]),
            [32 | 1, 0x80 | 2]
        );
        assert_eq!(entries(&encoder), 0);
        assert_eq!(block(&mut encoder, &[("foo", "bar")])[0], 0);
        encoder.resize(100);
        assert_eq!(
            block(&mut encoder, &[("foo", "bar")])[..3],
            [32 + 31, 69, 64]
        );
        encoder.resize(0);
        assert_eq!(block(&mut encoder, &[("foo", "bar")])[..2], [32, 0]);
    }

    // Ports h2 0.4.21: src/hpack/encoder.rs test_decreasing_table_size_without_eviction
    // Boundary: a table shrunk to still hold its entry keeps it.
    #[test]
    fn a_table_shrunk_above_its_entries_keeps_them() {
        let mut encoder = Encoder::new();
        let _ = block(&mut encoder, &[("foo", "bar")]);
        encoder.resize(100);
        assert_eq!(entries(&encoder), 1);
        assert_eq!(
            block(&mut encoder, &[("foo", "bar")]),
            [32 + 31, 69, 0x80 + 62]
        );
    }

    // Ports h2 0.4.21: src/hpack/encoder.rs test_nameless_header
    // State transition: a name given twice in one block -- h2's field
    // without a name, which repeats the last one's, is a name repeated
    // here -- its second value inserted by the first's index.
    #[test]
    fn a_name_twice_in_a_block_is_inserted_by_its_index() {
        let mut encoder = Encoder::new();
        let both = block(&mut encoder, &[("hello", "world"), ("hello", "zomg")]);
        assert_eq!(both[..2], [0x40, 0x80 | 4]);
        assert_eq!(text(&both[2..6]), "hello");
        assert_eq!(both[6], 0x80 | 4);
        assert_eq!(text(&both[7..11]), "world");
        assert_eq!(both[11..13], [0x40 + 62, 0x80 | 3]);
        assert_eq!(text(&both[13..]), "zomg");
    }

    // Ports h2 0.4.21: src/hpack/encoder.rs test_large_size_update
    // Boundary: a size update of five octets, past the cap the encoder
    // keeps (raised here as h2's test raises it).
    #[test]
    fn a_large_size_update_is_written_in_five_octets() {
        let mut encoder = Encoder::new();
        encoder.max_allowed = usize::MAX;
        encoder.resize(1_912_930_560);
        assert_eq!(encoder.size_update, Some(SizeUpdate::One(1_912_930_560)));
        assert_eq!(block(&mut encoder, &[]), [63, 225, 129, 148, 144, 7]);
    }

    // Ports h2 0.4.21: src/hpack/encoder.rs test_large_size_update_is_capped
    // Boundary: a peer's size past 4096 is held to 4096.
    #[test]
    fn a_peer_s_large_size_is_capped() {
        let mut encoder = Encoder::with_size(0);
        encoder.resize(1_912_930_560);
        assert_eq!(encoder.size_update, Some(SizeUpdate::One(DEFAULT_SIZE)));
        assert_eq!(block(&mut encoder, &[]), [63, 225, 31]);
        assert_eq!(encoder.table().max_size(), DEFAULT_SIZE);
    }

    // Boundary of RFC 7541 section 5.1's integers: below the prefix's
    // largest, at it (a second octet of 0), one continuation octet, two,
    // and the largest value (RFC 7541 Appendix C.1.2's 1337 among them).
    #[test]
    fn integers_are_written_by_their_prefix() {
        let written = |value: usize, prefix: u32| {
            let mut out = Vec::new();
            integer(value, prefix, 0, &mut out);
            out
        };
        assert_eq!(written(10, 5), [10]);
        assert_eq!(written(30, 5), [30]);
        assert_eq!(written(31, 5), [31, 0]);
        assert_eq!(written(1337, 5), [31, 154, 10]);
        assert_eq!(written(127 + 128, 7), [127, 128, 1]);
        assert_eq!(written(usize::MAX, 4).len(), 11);
    }

    // Boundary: a string whose code takes 126 octets keeps its length in
    // one octet; 127 octets move the code on by a second, and 255 and more
    // by a third.
    #[test]
    fn a_long_string_s_length_moves_its_code_on() {
        for (length, head) in [(126 * 8 / 5, 1), (127 * 8 / 5, 2), (20_000, 3)] {
            let value = "0".repeat(length);
            let mut out = vec![0xaa];
            super::string(value.as_bytes(), &mut out);
            let code = (length * 5).div_ceil(8);
            assert_eq!(out.len(), 1 + head + code, "{length}");
            assert_eq!(out[1] & 0x80, 0x80);
            assert_eq!(text(&out[1 + head..]), value);
        }
    }

    // Ports h2 0.4.21: src/hpack/encoder.rs test_evicted_overflow -- an
    // empty test h2 ignores ("Not sure what the best way to do this is"):
    // the eviction it names is held by the round trips of the hpack tests'
    // properties, which evict on every table size.
    #[test]
    fn eviction_s_overflow_is_held_by_the_round_trips() {
        let mut encoder = Encoder::with_size(64);
        let mut decoder = crate::http2::hpack::Decoder::new(64);
        for number in 0..10 {
            let name = format!("x-{number}");
            let written = block(&mut encoder, &[(&name, "value")]);
            let mut fields = Vec::new();
            decoder
                .decode(&written, |name, value| {
                    fields.push((name.to_vec(), value.to_vec()));
                })
                .expect("a block the encoder wrote");
            assert_eq!(fields, [(name.into_bytes(), b"value".to_vec())]);
            assert_eq!(entries(&encoder), 1);
        }
    }
}
