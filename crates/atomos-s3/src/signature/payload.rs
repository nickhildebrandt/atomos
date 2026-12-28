// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s-sigv4`: `crates/s3s-sigv4/src/amz_content_sha256.rs`; `s3s`:
//! `crates/s3s/src/stream/upload_stream.rs`; a check fed bytes, with no stream
//! of its own.
//!
//! What a request says of its body, `x-amz-content-sha256`, and the check
//! of a body against the digest it names (s3s's `UploadStream`, the
//! digest a body is checked against at its end), rewritten: the digest is
//! read as `SigV4` writes it, lower case alone, and the check is a value
//! fed bytes as they come and asked once at the end, with no stream of its
//! own.

use atomos_cryptography::{digest, secret};

/// The payload line of a request that commits to no body: a presigned
/// URL's, or one whose header says so.
pub const UNSIGNED: &str = "UNSIGNED-PAYLOAD";

/// An `aws-chunked` body's form, by what `x-amz-content-sha256` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Streaming {
    /// `STREAMING-AWS4-HMAC-SHA256-PAYLOAD`: every chunk signed, no trailer.
    SignedChunks,
    /// `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`: every chunk signed, and
    /// a signed trailer.
    SignedChunksAndTrailer,
    /// `STREAMING-UNSIGNED-PAYLOAD-TRAILER`: chunks unsigned, a trailer
    /// unsigned.
    UnsignedChunksAndTrailer,
}

impl Streaming {
    /// Every form.
    pub const ALL: [Self; 3] = [
        Self::SignedChunks,
        Self::SignedChunksAndTrailer,
        Self::UnsignedChunksAndTrailer,
    ];

    /// The word `x-amz-content-sha256` names it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::SignedChunks => "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
            Self::SignedChunksAndTrailer => "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER",
            Self::UnsignedChunksAndTrailer => "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
        }
    }

    /// Whether its chunks are signed.
    #[must_use]
    pub fn signed(self) -> bool {
        matches!(self, Self::SignedChunks | Self::SignedChunksAndTrailer)
    }

    /// Whether a trailer follows its last chunk.
    #[must_use]
    pub fn trailed(self) -> bool {
        matches!(
            self,
            Self::SignedChunksAndTrailer | Self::UnsignedChunksAndTrailer
        )
    }
}

/// What `x-amz-content-sha256` says of a body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContentSha256 {
    /// The body's SHA-256, checked when the body has come.
    Digest([u8; digest::SHA256]),
    /// No commitment: `UNSIGNED-PAYLOAD`.
    Unsigned,
    /// An `aws-chunked` body of a form atomos reads.
    Streaming(Streaming),
    /// `SigV4a`'s ECDSA forms, `STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD` and
    /// its trailer's: named so that they are refused as not served, never
    /// as malformed.
    Ecdsa,
}

/// The value is none of `SigV4`'s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "x-amz-content-sha256 is 64 lower-case hexadecimal digits, UNSIGNED-PAYLOAD or a streaming form"
)]
pub struct Malformed;

impl ContentSha256 {
    /// The value `text` writes.
    ///
    /// # Errors
    ///
    /// [`Malformed`], for anything else.
    pub fn read(text: &[u8]) -> Result<Self, Malformed> {
        if let Some(form) = Streaming::ALL
            .into_iter()
            .find(|form| form.word().as_bytes() == text)
        {
            return Ok(Self::Streaming(form));
        }
        match text {
            b"UNSIGNED-PAYLOAD" => Ok(Self::Unsigned),
            b"STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD"
            | b"STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD-TRAILER" => Ok(Self::Ecdsa),
            _ => {
                if text.len() != 2 * digest::SHA256
                    || !text
                        .iter()
                        .all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f'))
                {
                    return Err(Malformed);
                }
                let mut bytes = [0; digest::SHA256];
                hex::decode_to_slice(text, &mut bytes).map_err(|_| Malformed)?;
                Ok(Self::Digest(bytes))
            }
        }
    }
}

/// The most headers a trailer may be declared with: S3 sends one, a
/// checksum; eight leaves room.
pub const MOST_TRAILERS: usize = 8;

/// The header a signed trailer's signature is in, which no declaration
/// names: the trailer gives it beside the headers declared.
pub(crate) const TRAILER_SIGNATURE: &str = "x-amz-trailer-signature";

/// Whether `name` may be declared as a trailer's header: a token in lower
/// case, as `x-amz-trailer` names one, and not the trailer's signature. The
/// one predicate of a declaration, which [`Trailers::read`] reads the
/// header by and the decoder holds the names it is given to.
pub(crate) fn declarable(name: &str) -> bool {
    !name.is_empty() && name != TRAILER_SIGNATURE && name.bytes().all(super::token_in_lower_case)
}

/// The names `x-amz-trailer` declares an `aws-chunked` body's trailer
/// headers by: header names apart by commas and optional spaces, each
/// once, kept in lower case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trailers {
    /// The names, in the order declared.
    names: Vec<String>,
}

/// The declaration is no list of header names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("x-amz-trailer is one to eight header names apart by commas, each once")]
pub struct Undeclared;

impl Trailers {
    /// The names `text` declares.
    ///
    /// # Errors
    ///
    /// [`Undeclared`], for an empty name, a byte no header name holds,
    /// the trailer's signature, a name given twice, or more than
    /// [`MOST_TRAILERS`] names.
    pub fn read(text: &str) -> Result<Self, Undeclared> {
        let mut names: Vec<String> = Vec::new();
        for name in text.split(',').map(|name| name.trim_matches([' ', '\t'])) {
            let name = name.to_ascii_lowercase();
            if !declarable(&name) || names.contains(&name) || names.len() == MOST_TRAILERS {
                return Err(Undeclared);
            }
            names.push(name);
        }
        Ok(Self { names })
    }

    /// The names, in the order declared.
    #[must_use]
    pub fn into_names(self) -> Vec<String> {
        self.names
    }
}

/// A body checked against the SHA-256 its request signed: fed the bytes
/// as they come, asked once they have all come.
#[derive(Debug, Clone)]
pub struct DigestCheck {
    /// The digest signed.
    expected: [u8; digest::SHA256],
    /// The digest of what came so far.
    running: digest::Hashing,
}

/// The body is not the one signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the body's SHA-256 is not the one x-amz-content-sha256 signed")]
pub struct Mismatch;

impl DigestCheck {
    /// A check of a body against `expected`.
    #[must_use]
    pub fn new(expected: [u8; digest::SHA256]) -> Self {
        Self {
            expected,
            running: digest::Hashing::content(),
        }
    }

    /// `bytes` come, after what came before.
    pub fn update(&mut self, bytes: &[u8]) {
        self.running.update(bytes);
    }

    /// Whether everything that came is the body signed.
    ///
    /// # Errors
    ///
    /// [`Mismatch`], where it is not: nothing the body was read for may be
    /// kept.
    pub fn finish(self) -> Result<(), Mismatch> {
        if secret::equal(&self.running.finish(), &self.expected) {
            Ok(())
        } else {
            Err(Mismatch)
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::digest;
    use proptest::prelude::*;

    use super::{
        ContentSha256, DigestCheck, Malformed, Mismatch, Streaming, TRAILER_SIGNATURE, Trailers,
        Undeclared, declarable,
    };

    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn every_value_sigv4_names_is_read_to_what_it_says() {
        // Partition: each value of x-amz-content-sha256. Oracle: the S3
        // API reference's "Common Request Headers".
        assert_eq!(
            ContentSha256::read(EMPTY.as_bytes()),
            Ok(ContentSha256::Digest(digest::content(b"")))
        );
        assert_eq!(
            ContentSha256::read(b"UNSIGNED-PAYLOAD"),
            Ok(ContentSha256::Unsigned)
        );
        for form in Streaming::ALL {
            assert_eq!(
                ContentSha256::read(form.word().as_bytes()),
                Ok(ContentSha256::Streaming(form))
            );
        }
        assert_eq!(
            ContentSha256::read(b"STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD"),
            Ok(ContentSha256::Ecdsa)
        );
        assert_eq!(
            ContentSha256::read(b"STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD-TRAILER"),
            Ok(ContentSha256::Ecdsa)
        );
    }

    #[test]
    fn a_value_of_no_form_is_refused() {
        for text in [
            EMPTY.to_uppercase().as_bytes(),
            &EMPTY.as_bytes()[..63],
            b"unsigned-payload",
            b"STREAMING-UNSIGNED-PAYLOAD",
            b"",
        ] {
            assert_eq!(ContentSha256::read(text), Err(Malformed));
        }
    }

    #[test]
    fn each_form_says_whether_it_is_signed_and_trailed() {
        assert!(Streaming::SignedChunks.signed() && !Streaming::SignedChunks.trailed());
        assert!(
            Streaming::SignedChunksAndTrailer.signed()
                && Streaming::SignedChunksAndTrailer.trailed()
        );
        assert!(
            !Streaming::UnsignedChunksAndTrailer.signed()
                && Streaming::UnsignedChunksAndTrailer.trailed()
        );
    }

    #[test]
    fn a_body_is_the_one_signed_only_with_every_byte() {
        // State: bytes fed in pieces, then asked. Oracle: SHA-256 of the
        // whole.
        let mut check = DigestCheck::new(digest::content(b"hello world"));
        check.update(b"hello ");
        check.update(b"world");
        assert_eq!(check.finish(), Ok(()));
        let mut short = DigestCheck::new(digest::content(b"hello world"));
        short.update(b"hello");
        assert_eq!(short.finish(), Err(Mismatch));
    }

    #[test]
    fn a_trailer_is_declared_by_its_names_each_once() {
        // Partition: one name, several with spaces and case, and each way
        // a declaration is refused. Oracle: S3's x-amz-trailer, a comma
        // list of header names.
        assert_eq!(
            Trailers::read("x-amz-checksum-crc32").map(Trailers::into_names),
            Ok(vec!["x-amz-checksum-crc32".to_owned()])
        );
        assert_eq!(
            Trailers::read("X-Amz-Checksum-Crc32 ,\tx-amz-meta-a").map(Trailers::into_names),
            Ok(vec![
                "x-amz-checksum-crc32".to_owned(),
                "x-amz-meta-a".to_owned()
            ])
        );
        let most: Vec<String> = (0..8).map(|index| format!("h{index}")).collect();
        assert_eq!(
            Trailers::read(&most.join(",")).map(|read| read.into_names().len()),
            Ok(8)
        );
        let more: Vec<String> = (0..9).map(|index| format!("h{index}")).collect();
        for text in ["", "a,,b", "a,a", "a b", "a;b", "\u{e4}", &more.join(",")] {
            assert_eq!(Trailers::read(text), Err(Undeclared), "{text}");
        }
        assert_ne!(Undeclared.to_string(), "");
    }

    #[test]
    fn a_declaration_never_names_the_trailer_s_signature() {
        // Partition: the signature's header, in any case, alone and in a
        // list; oracle: S3's x-amz-trailer-signature, which the trailer
        // gives beside the headers declared and no declaration names. The
        // decoder refused it where verification had read it (review of
        // s3fork1, finding 3): one predicate now reads both.
        for text in [
            TRAILER_SIGNATURE,
            "X-Amz-Trailer-Signature",
            "x-amz-checksum-crc32, x-amz-trailer-signature",
        ] {
            assert_eq!(Trailers::read(text), Err(Undeclared), "{text}");
        }
    }

    #[test]
    fn a_lower_case_token_but_the_signature_is_declarable() {
        // Partition: a declarable name is a lower-case token other than
        // the signature's.
        assert!(declarable("x-amz-checksum-crc64nvme"));
        for name in [
            "",
            "X-Amz-Checksum-Crc32",
            "x amz",
            "x-amz:",
            TRAILER_SIGNATURE,
        ] {
            assert!(!declarable(name), "{name}");
        }
    }

    #[test]
    fn one_name_is_declared_exactly_where_it_is_declarable() {
        // The unit twin of the property below, at its partitions' edges.
        for name in ["a", "x-amz-meta-~", "a(", "", TRAILER_SIGNATURE] {
            assert_eq!(Trailers::read(name).is_ok(), declarable(name), "{name}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        // Property: the header's reader and the decoder's check agree on
        // every one name written in lower case without the list's
        // separators -- the one meaning of a declaration.
        #[test]
        fn a_declared_name_is_one_the_decoder_holds(name in "[!-+--~&&[^A-Z]]{0,24}") {
            prop_assert_eq!(Trailers::read(&name).is_ok(), declarable(&name));
        }

        #[test]
        fn any_split_of_a_body_checks_as_the_whole(body in proptest::collection::vec(any::<u8>(), 0..256), at in 0_usize..256) {
            let at = at.min(body.len());
            let mut check = DigestCheck::new(digest::content(&body));
            check.update(&body[..at]);
            check.update(&body[at..]);
            prop_assert_eq!(check.finish(), Ok(()));
        }
    }
}
