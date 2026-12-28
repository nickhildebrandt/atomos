// SPDX-License-Identifier: Apache-2.0
//
// From h2 0.4.21's src/hpack/huffman/decode.rs by the h2 authors (Carl
// Lerche, Sean McArthur and contributors), under the MIT licence, whose
// notice is in this crate's ATTRIBUTION.md: the decoder -- twelve bits a
// look on its fast path, the tables walked one octet a step beside it --
// its reference decoder and its tests are theirs; decoding into a `Vec` it
// takes back on a refusal, with no cast, and the random inputs drawn by
// proptest are atomos's own.

//! A Huffman-encoded string decoded (RFC 7541 section 5.2). The fast path
//! looks the next twelve bits up in the fast table, which gives the one or
//! two symbols they begin with: letters and digits take five to seven bits,
//! so one look mostly decodes two. A code longer than twelve bits -- a
//! control octet, one past ASCII -- and the input's last bits are decoded by
//! walking the decoder's tables an octet at a time. The padding after the
//! last code is at most seven bits, all ones; anything else, and the end of
//! string's code, is refused.

use super::table::{DECODE_TABLE, FAST_DECODE_TABLE};
use crate::http2::hpack::Undecodable;

/// The bits the fast table decodes a look.
const FAST_BITS: usize = 12;

/// The longest code, in bits: the end of string's and three control
/// octets'.
const LONGEST: usize = 30;

/// The entries of one of the decoder's tables: one input octet.
const WIDTH: usize = 256;

/// The high byte of a branch of the decoder's tables: bit 15 of the entry.
const BRANCH: u8 = 0x80;

/// `src` decoded after what `out` holds, which is left as it was where
/// `src` is refused.
///
/// The output is reserved for the most `src` can hold, one symbol for each
/// five of its bits, and one more octet for the fast path, which writes two
/// whatever it decoded; what was not decoded into is taken back.
pub(in crate::http2::hpack) fn decode(src: &[u8], out: &mut Vec<u8>) -> Result<(), Undecodable> {
    let base = out.len();
    out.resize(base + src.len() * 8 / 5 + 1, 0);
    let decoded = into(src, &mut out[base..]);
    out.truncate(base + *decoded.as_ref().unwrap_or(&0));
    decoded.map(|_| ())
}

/// `src` decoded into `dst`, which holds room for the most it can hold:
/// how many octets were written.
fn into(src: &[u8], dst: &mut [u8]) -> Result<usize, Undecodable> {
    let mut at = 0;
    // The bits not yet decoded, from the most significant: `bits` of them.
    let mut acc = 0_u64;
    let mut bits = 0_usize;
    let mut pos = 0;
    'refill: loop {
        // While eight octets or more remain, load eight at once and count
        // as many whole octets as fit under the bits held (56 to 63 of
        // them): those that did not fit land in the low end of `acc` all
        // the same, and the next load ORs the same values over them.
        if let Some(word) = src.get(pos..).and_then(<[u8]>::first_chunk::<8>) {
            acc |= u64::from_be_bytes(*word) >> bits;
            pos += (63 - bits) >> 3;
            bits |= 0b11_1000;
        } else {
            while bits <= 56 && pos < src.len() {
                acc |= u64::from(src[pos]) << (56 - bits);
                pos += 1;
                bits += 8;
            }
        }
        while bits >= FAST_BITS {
            let [high, low, ..] = acc.to_be_bytes();
            let looked = usize::from(u16::from_be_bytes([high, low]) >> 4);
            let [first, second, count, used] = FAST_DECODE_TABLE[looked].to_le_bytes();
            if count == 0 {
                // A code longer than the fast table's: refill first where it
                // may not all be held yet, then walk the tables.
                if bits < LONGEST && pos < src.len() {
                    continue 'refill;
                }
                walk(&mut acc, &mut bits, dst, &mut at)?;
            } else {
                dst[at] = first;
                dst[at + 1] = second;
                at += usize::from(count);
                acc <<= used;
                bits -= usize::from(used);
            }
        }
        if pos >= src.len() {
            break;
        }
    }
    // The input's end: fewer than twelve bits left, padding or codes.
    while bits > 0 {
        if bits < 8 && acc >> (64 - bits) == (1 << bits) - 1 {
            break;
        }
        walk(&mut acc, &mut bits, dst, &mut at)?;
    }
    Ok(at)
}

/// One code of any length decoded by walking the decoder's tables an
/// octet at a time from table 0, its symbol written at `dst[*at]`: refused
/// where the bits held end inside it, or it is the end of string's.
///
/// Inlined as h2 inlines it: without, h2 measured its ASCII benchmarks 35
/// per cent slower.
#[expect(
    clippy::inline_always,
    reason = "h2 measured its ASCII benchmarks 35 per cent slower with this call not inlined"
)]
#[inline(always)]
fn walk(
    acc: &mut u64,
    bits: &mut usize,
    dst: &mut [u8],
    at: &mut usize,
) -> Result<(), Undecodable> {
    let mut table = 0;
    loop {
        let entry = DECODE_TABLE[table * WIDTH + usize::from(acc.to_be_bytes()[0])];
        let [symbol, high] = entry.to_le_bytes();
        if high & BRANCH == 0 {
            let used = usize::from(high);
            if used > *bits {
                return Err(Undecodable::Huffman);
            }
            dst[*at] = symbol;
            *at += 1;
            *acc <<= used;
            *bits -= used;
            return Ok(());
        }
        table = usize::from(high & !BRANCH);
        if *bits < 8 || table == 0 {
            return Err(Undecodable::Huffman);
        }
        *acc <<= 8;
        *bits -= 8;
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::sync::LazyLock;

    use proptest::prelude::*;

    use super::decode;
    use crate::http2::hpack::Undecodable;
    use crate::http2::hpack::huffman::table::{ENCODE_CODE_LENGTHS, ENCODE_CODES};

    /// `src` decoded alone.
    fn decoded_alone(src: &[u8]) -> Result<Vec<u8>, Undecodable> {
        let mut out = Vec::new();
        decode(src, &mut out).map(|()| out)
    }

    /// The plainest decoder there is, the real one's reference: the input
    /// as a text of '0' and '1', and the first code it begins with taken
    /// off, again and again -- no code is another's prefix, so at most one
    /// matches. The end of string is left out: encoded, it is an error
    /// (RFC 7541 section 5.2). What no code matches must be padding: fewer
    /// than eight bits, all ones.
    fn reference_decoded(src: &[u8]) -> Result<Vec<u8>, Undecodable> {
        static CODES: LazyLock<Vec<String>> = LazyLock::new(|| {
            ENCODE_CODES
                .iter()
                .zip(ENCODE_CODE_LENGTHS.iter())
                .map(|(&code, &length)| format!("{code:0length$b}", length = usize::from(length)))
                .collect()
        });
        let codes = &*CODES;
        let bits = src.iter().fold(String::new(), |mut bits, byte| {
            let _ = write!(bits, "{byte:08b}");
            bits
        });
        let mut decoded = Vec::new();
        let mut rest: &str = &bits;
        while let Some(symbol) = (0..256).find(|&symbol| rest.starts_with(&codes[symbol])) {
            decoded.push(u8::try_from(symbol).expect("a byte's symbol"));
            rest = &rest[codes[symbol].len()..];
        }
        if rest.len() >= 8 || rest.contains('0') {
            return Err(Undecodable::Huffman);
        }
        Ok(decoded)
    }

    // Ports h2 0.4.21: src/hpack/huffman/decode.rs decode_single_byte
    // Partition of one octet of input: a five-bit code, another, a six-bit
    // one, each with its padding.
    #[test]
    fn one_octet_decodes_to_its_symbol() {
        assert_eq!(decoded_alone(&[0b0011_1111]).as_deref(), Ok(&b"o"[..]));
        assert_eq!(decoded_alone(&[7]).as_deref(), Ok(&b"0"[..]));
        assert_eq!(decoded_alone(&[(0x21 << 2) + 3]).as_deref(), Ok(&b"A"[..]));
    }

    // Ports h2 0.4.21: src/hpack/huffman/decode.rs single_char_multi_byte
    // Partition of codes past one octet: twelve bits, thirteen, thirty --
    // the tables walked two and four octets deep.
    #[test]
    fn one_code_over_several_octets_decodes_to_its_symbol() {
        assert_eq!(decoded_alone(&[255, 160 + 15]).as_deref(), Ok(&b"#"[..]));
        assert_eq!(decoded_alone(&[255, 200 + 7]).as_deref(), Ok(&b"$"[..]));
        assert_eq!(
            decoded_alone(&[255, 255, 255, 240 + 3]).as_deref(),
            Ok(&b"\x0a"[..])
        );
    }

    // Ports h2 0.4.21: src/hpack/huffman/decode.rs multi_char
    // Partition: two symbols in two octets, a long code and a short one,
    // and two codes in one look of the fast table.
    #[test]
    fn two_codes_decode_to_two_symbols() {
        assert_eq!(decoded_alone(&[254, 1]).as_deref(), Ok(&b"!0"[..]));
        assert_eq!(
            decoded_alone(&[0b0101_0011, 0b1111_1000]).as_deref(),
            Ok(&b" !"[..])
        );
    }

    // Ports h2 0.4.21: src/hpack/huffman/decode.rs rejects_eos_and_invalid_padding
    // Partition of RFC 7541 section 5.2's refusals: padding of eight ones,
    // the end of string's code whole, and padding with a zero in it.
    #[test]
    fn the_end_of_string_and_bad_padding_are_refused() {
        assert_eq!(decoded_alone(&[0xff]), Err(Undecodable::Huffman));
        assert_eq!(
            decoded_alone(&[0xff, 0xff, 0xff, 0xff]),
            Err(Undecodable::Huffman)
        );
        assert_eq!(decoded_alone(&[0]), Err(Undecodable::Huffman));
    }

    // Boundary: the end of string's thirty bits after eight octets of
    // eight-bit codes, met at the fast path's refill; a refused string
    // leaves the output as it was, and nothing decodes to nothing.
    #[test]
    fn a_refusal_after_codes_takes_back_what_was_decoded() {
        let mut out = b"kept".to_vec();
        let mut src = vec![0xf8; 8];
        src.extend_from_slice(&[0xff, 0xff, 0xff, 0xfc]);
        assert_eq!(decode(&src, &mut out), Err(Undecodable::Huffman));
        assert_eq!(out, b"kept");
        assert_eq!(decoded_alone(b""), Ok(Vec::new()));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        // Ports h2 0.4.21: src/hpack/huffman/decode.rs matches_reference_on_arbitrary_bytes
        // Differential against the reference decoder: any octets, mostly
        // refused (h2 drew 10,000 from a seeded generator).
        #[test]
        fn any_octets_decode_as_the_reference_decodes_them(src in proptest::collection::vec(any::<u8>(), 0..40)) {
            prop_assert_eq!(decoded_alone(&src), reference_decoded(&src));
        }

        // Ports h2 0.4.21: src/hpack/huffman/decode.rs matches_reference_on_arbitrary_bytes
        // Differential, the octets' top three bits set: long codes and the
        // end of string's beginnings.
        #[test]
        fn high_octets_decode_as_the_reference_decodes_them(src in proptest::collection::vec(0xe0_u8..=0xff, 0..40)) {
            prop_assert_eq!(decoded_alone(&src), reference_decoded(&src));
        }
    }

    // Exhaustive, differential: every input of two octets, and each whose
    // first octet begins a long code after eight octets of '&' (an
    // eight-bit code), so that the fast path's refill meets it.
    #[test]
    fn every_input_of_two_octets_decodes_as_the_reference_decodes_it() {
        for first in 0..=u8::MAX {
            for second in 0..=u8::MAX {
                let src = [first, second];
                assert_eq!(decoded_alone(&src), reference_decoded(&src), "{src:?}");
                if first >= 0xf0 {
                    let mut long = vec![0xf8; 8];
                    long.extend_from_slice(&src);
                    assert_eq!(decoded_alone(&long), reference_decoded(&long), "{long:?}");
                }
            }
        }
    }
}
