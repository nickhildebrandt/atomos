// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! Base64 of RFC 4648, standard alphabet, padded, through OpenSSL's block
//! functions (`EVP_EncodeBlock`, `EVP_DecodeBlock`).

use std::ffi::c_int;

use crate::cvt_n;
use crate::error::{ErrorStack, Refusal};
use crate::raw::sys as ffi;

/// The most input bytes one `EVP_EncodeBlock` call takes here: a multiple
/// of 3, so that each piece's encoding ends without padding and joins the
/// next's, and small enough that its length and its encoding's are C
/// `int`s.
const PIECE: usize = 3 << 20;

/// The length of the encoding of `length` bytes: 4 characters for every 3
/// bytes, the last 3 padded.
fn encoded_length(length: usize) -> usize {
    length.div_ceil(3) * 4
}

/// `EVP_EncodeBlock()` (`openssl/evp.h`): `bytes` in base64, padded.
#[doc(alias = "EVP_EncodeBlock")]
#[must_use]
pub fn encode_block(bytes: &[u8]) -> String {
    let mut out: Vec<u8> = Vec::with_capacity(encoded_length(bytes.len()) + 1);
    for piece in bytes.chunks(PIECE) {
        let start = out.len();
        // The piece's encoding, and the NUL OpenSSL writes after it.
        out.reserve(encoded_length(piece.len()) + 1);
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_possible_wrap,
            reason = "a piece is at most PIECE bytes, which a C int counts"
        )]
        let length = piece.len() as c_int;
        // The room after the bytes so far, at `start`.
        let target = out.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        // SAFETY: OS-6: OpenSSL reads the piece as its length, and writes
        // its encoding, 4 characters for every 3 bytes, the last 3 padded,
        // and a NUL after them, into the room reserved above, at `target`.
        let written = unsafe { ffi::EVP_EncodeBlock(target, piece.as_ptr(), length) };
        // OpenSSL answers what it wrote, the NUL not counted, never less
        // than 0; and never more than the room, so the length is held to it.
        let written =
            usize::try_from(written).map_or(0, |written| written.min(encoded_length(piece.len())));
        // SAFETY: OS-6: OpenSSL initialised the `written` bytes after
        // `start`, within the vector's capacity.
        unsafe { out.set_len(start + written) };
    }
    // OpenSSL writes only base64's alphabet and `=`, all ASCII, so the text
    // is the bytes as they are.
    String::from_utf8_lossy(&out).into_owned()
}

/// `EVP_DecodeBlock()` (`openssl/evp.h`): the bytes the base64 of `text`
/// writes, padded or not, after white space at its ends is trimmed; an empty
/// text is no bytes.
///
/// # Errors
///
/// Where `text` is no base64 OpenSSL reads, or longer than it counts in a C
/// `int`.
#[doc(alias = "EVP_DecodeBlock")]
pub fn decode_block(text: &str) -> Result<Vec<u8>, ErrorStack> {
    let text = text.trim();
    // OpenSSL answers an error for an empty text (OpenSSL issue 12143).
    if text.is_empty() {
        return Ok(vec![]);
    }
    let Ok(length) = c_int::try_from(text.len()) else {
        return Err(ErrorStack::refused(Refusal::TooLong(
            "a base64 text longer than OpenSSL counts in a C int",
        )));
    };
    let mut out = Vec::with_capacity(text.len().div_ceil(4) * 3);
    // SAFETY: OS-6: OpenSSL reads the text as its length, and writes 3
    // bytes for every 4 characters, the last 4 counted whole, into the
    // room reserved above; it never writes more.
    let written = cvt_n(unsafe { ffi::EVP_DecodeBlock(out.as_mut_ptr(), text.as_ptr(), length) })?;
    let written = usize::try_from(written).map_or(0, |written| written.min(out.capacity()));
    // SAFETY: OS-6: OpenSSL initialised the `written` bytes, within the
    // vector's capacity.
    unsafe { out.set_len(written) };
    // OpenSSL decodes the padding as zero bytes: one for each `=`.
    let padding = text
        .bytes()
        .rev()
        .take(2)
        .take_while(|&byte| byte == b'=')
        .count();
    out.truncate(written.saturating_sub(padding));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::ffi::c_int;

    use super::{PIECE, decode_block, encode_block};
    use crate::error::Refusal;

    /// RFC 4648's test vectors, section 10.
    const VECTORS: [(&str, &str); 7] = [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ];

    /// Verifies: REQ-CRYPTO-268. Technique: boundary. Oracle: specification.
    #[test]
    fn rfc_4648_s_vectors_encode_and_decode() {
        for (bytes, text) in VECTORS {
            assert_eq!(encode_block(bytes.as_bytes()), text, "{bytes}");
            assert_eq!(
                decode_block(text).expect("decoded"),
                bytes.as_bytes(),
                "{text}"
            );
        }
    }

    /// Verifies: REQ-CRYPTO-268. Technique: syntax. Oracle: specification.
    #[test]
    fn white_space_at_the_ends_is_trimmed_before_decoding() {
        assert_eq!(decode_block(" Zm9vYmFy\n").expect("decoded"), b"foobar");
        assert_eq!(decode_block(" Zm9vYg==\n").expect("decoded"), b"foob");
        assert_eq!(decode_block(" \n").expect("decoded"), b"");
    }

    /// Verifies: REQ-CRYPTO-268. Technique: syntax. Oracle: specification.
    #[test]
    fn what_is_no_base64_is_refused() {
        assert!(decode_block("Zm9v!").is_err());
        assert!(decode_block("Zm9 vYmFy").is_err());
    }

    /// Verifies: REQ-CRYPTO-268, OS-6. Technique: boundary. Oracle: relation.
    #[test]
    fn an_input_of_several_pieces_encodes_as_one() {
        let bytes: Vec<u8> = (0..=u8::MAX).cycle().take(PIECE + 2).collect();
        let text = encode_block(&bytes);
        assert_eq!(text.len(), (PIECE + 2).div_ceil(3) * 4);
        assert!(text.ends_with('='), "the last piece is padded");
        assert_eq!(decode_block(&text).expect("decoded"), bytes);
    }

    /// Verifies: OS-6, REQ-CRYPTO-275. Technique: boundary. Oracle: specification.
    #[test]
    fn a_text_longer_than_a_c_int_counts_is_refused() {
        let length = usize::try_from(c_int::MAX).expect("a C int") + 1;
        // NUL bytes, zeroed, so the pages are mapped and never written.
        let text = String::from_utf8(vec![0; length]).expect("ASCII");
        let refused = decode_block(&text).expect_err("refused");
        assert!(
            matches!(refused.refusal(), Some(Refusal::TooLong(_))),
            "{}",
            atomos_error::said(&refused)
        );
    }
}
