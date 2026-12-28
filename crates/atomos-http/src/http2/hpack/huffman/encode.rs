// SPDX-License-Identifier: Apache-2.0
//
// From h2 0.4.21's src/hpack/huffman/encode.rs by the h2 authors (Carl
// Lerche, Sean McArthur and contributors), under the MIT licence, whose
// notice is in this crate's ATTRIBUTION.md: the encoder, writing four
// octets at a time, and its tests are theirs; writing into a `Vec` with no
// cast is atomos's own.

//! A string Huffman-encoded (RFC 7541 section 5.2), straight after what the
//! block holds already: the codes gathered in a word of 64 bits and written
//! four octets at a time, the last octet padded with the end of string's
//! first bits, all ones.

use super::table::{ENCODE_CODE_LENGTHS, ENCODE_CODES};

/// `src` Huffman-encoded after what `out` holds.
pub(in crate::http2::hpack) fn encode(src: &[u8], out: &mut Vec<u8>) {
    let mut bits = 0_u64;
    let mut length = 0_usize;
    for &byte in src {
        let size = usize::from(ENCODE_CODE_LENGTHS[usize::from(byte)]);
        bits = (bits << size) | u64::from(ENCODE_CODES[usize::from(byte)]);
        length += size;
        if length >= 32 {
            let rest = length - 32;
            out.extend_from_slice(&(bits >> rest).to_be_bytes()[4..]);
            length = rest;
            bits &= (1 << rest) - 1;
        }
    }
    if length != 0 {
        let padding = (8 - length % 8) % 8;
        bits = (bits << padding) | ((1 << padding) - 1);
        length += padding;
        while length != 0 {
            length -= 8;
            out.push((bits >> length).to_be_bytes()[7]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::encode;

    /// `src` encoded alone.
    fn encoded_alone(src: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode(src, &mut out);
        out
    }

    // Ports h2 0.4.21: src/hpack/huffman/encode.rs encode_single_byte
    // Partition of one symbol's code: five bits, five, six, each padded to
    // its octet with ones (RFC 7541 Appendix B).
    #[test]
    fn one_symbol_is_its_code_padded_with_ones() {
        assert_eq!(encoded_alone(b"o"), [0b0011_1111]);
        assert_eq!(encoded_alone(b"0"), [7]);
        assert_eq!(encoded_alone(b"A"), [(0x21 << 2) + 3]);
        assert_eq!(encoded_alone(b""), Vec::<u8>::new());
    }

    // Ports h2 0.4.21: src/hpack/huffman/encode.rs encode_rfc_example
    // Specification: RFC 7541 Appendix C.4.1's www.example.com.
    #[test]
    fn the_rfc_s_host_encodes_as_appendix_c_writes_it() {
        assert_eq!(
            encoded_alone(b"www.example.com"),
            [
                0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff
            ]
        );
    }

    // Boundary: four octets of codes exactly -- a word written, nothing
    // left to pad -- and one bit past them.
    #[test]
    fn a_whole_word_of_codes_takes_no_padding() {
        // '0' is five bits and '%' six: four of the one and two of the
        // other are thirty-two.
        assert_eq!(encoded_alone(b"0000%%"), [0x00, 0x00, 0x05, 0x55]);
        assert_eq!(encoded_alone(b"0000%%0"), [0x00, 0x00, 0x05, 0x55, 0x07]);
    }
}
