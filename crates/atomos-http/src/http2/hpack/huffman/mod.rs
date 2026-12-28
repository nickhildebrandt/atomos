// SPDX-License-Identifier: Apache-2.0
//
// From h2 0.4.21's src/hpack/huffman/mod.rs by the h2 authors (Carl Lerche,
// Sean McArthur and contributors), under the MIT licence, whose notice is in
// this crate's ATTRIBUTION.md: the module's parts and its tests are theirs;
// the tests' random strings drawn by proptest rather than a seeded generator
// are atomos's own.

//! The Huffman code of HPACK's strings (RFC 7541 section 5.2 and Appendix
//! B): a string encoded straight into the block being written, and one
//! decoded into the decoder's own buffer, every code checked, the padding
//! held to at most seven bits of ones and the end of string refused.

mod decode;
mod encode;
mod table;

pub(super) use decode::decode;
pub(super) use encode::encode;

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{decode, encode};
    use crate::http2::hpack::Undecodable;

    /// `src` decoded alone.
    fn huffman_decoded(src: &[u8]) -> Result<Vec<u8>, Undecodable> {
        let mut out = Vec::new();
        decode(src, &mut out).map(|()| out)
    }

    /// `src` encoded alone.
    fn huffman_encoded(src: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode(src, &mut out);
        out
    }

    // Ports h2 0.4.21: src/hpack/huffman/mod.rs encode_decode_str
    // Partition of the strings a block holds: names, pseudo-header fields'
    // names and values, a host, a path, upper and lower case, one long.
    #[test]
    fn the_strings_of_fields_encode_and_decode_back() {
        const DATA: &[&str] = &[
            "hello world",
            ":method",
            ":scheme",
            ":authority",
            "yahoo.co.jp",
            "GET",
            "http",
            ":path",
            "/images/top/sp2/cmn/logo-ns-130528.png",
            "example.com",
            "hpack-test",
            "xxxxxxx1",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.8; rv:16.0) Gecko/20100101 Firefox/16.0",
            "accept",
            "Accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "cookie",
            "B=76j09a189a6h4&b=3&s=0b",
            "TE",
            "Lorem ipsum dolor sit amet, consectetur adipiscing elit. Morbi non bibendum libero. \
             Etiam ultrices lorem ut.",
        ];
        for text in DATA {
            assert_eq!(
                huffman_decoded(&huffman_encoded(text.as_bytes())).as_deref(),
                Ok(text.as_bytes())
            );
        }
    }

    // Ports h2 0.4.21: src/hpack/huffman/mod.rs encode_decode_u8
    // Partition: control bytes, alone and in a row, and bytes past ASCII,
    // whose codes are the longest.
    #[test]
    fn bytes_outside_text_encode_and_decode_back() {
        const DATA: &[&[u8]] = &[b"\0", b"\0\0\0", b"\0\x01\x02\x03\x04\x05", b"\xFF\xF8"];
        for bytes in DATA {
            assert_eq!(
                huffman_decoded(&huffman_encoded(bytes)).as_deref(),
                Ok(*bytes)
            );
        }
    }

    // Ports h2 0.4.21: src/hpack/huffman/mod.rs encode_decode_all_octets
    // Exhaustive over the 256 octets, in one string.
    #[test]
    fn every_octet_encodes_and_decodes_back() {
        let all: Vec<u8> = (0..=u8::MAX).collect();
        assert_eq!(huffman_decoded(&huffman_encoded(&all)), Ok(all));
    }

    // Ports h2 0.4.21: src/hpack/huffman/mod.rs encode_decode_max_expansion
    // Boundary: '0' has a shortest code, five bits, so strings of it expand
    // the most as they decode and fill the decoder's reservation exactly;
    // every length from none to 99.
    #[test]
    fn the_shortest_code_s_strings_fill_the_decoder_s_reservation() {
        for length in 0..100 {
            let zeros = vec![b'0'; length];
            assert_eq!(
                huffman_decoded(&huffman_encoded(&zeros)),
                Ok(zeros),
                "{length}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        // Ports h2 0.4.21: src/hpack/huffman/mod.rs encode_decode_random
        // Property: any bytes, of any length up to 600, encode and decode
        // back (h2 drew one string of each length from a seeded generator).
        #[test]
        fn any_bytes_encode_and_decode_back(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
            prop_assert_eq!(huffman_decoded(&huffman_encoded(&bytes)), Ok(bytes));
        }
    }
}
