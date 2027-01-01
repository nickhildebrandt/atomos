// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s-sigv4`: `crates/s3s-sigv4/src/authorization.rs`; rewritten
//! without its nom grammar.
//!
//! A `SigV4` `Authorization` header:
//! `AWS4-HMAC-SHA256 Credential=<credential>, SignedHeaders=<names>, Signature=<signature>`.
//!
//! The three parts are read in the order every SDK writes them, each by its
//! own reader (the credential, the signed headers, the signature), so that
//! what is accepted is exactly what is verified.

use crate::signature::canonical::{ALGORITHM, SignedHeaders, Unlisted};
use crate::signature::credential::{self, Credential};
use crate::signature::key::{Signature, Unwritten};

/// The longest header read: a credential, 64 signed headers and a
/// signature are far shorter.
pub(crate) const LONGEST: usize = 4096;

/// A `SigV4` `Authorization` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorization {
    /// Whose key, for what scope.
    pub credential: Credential,
    /// The headers the signature covers.
    pub signed_headers: SignedHeaders,
    /// The signature.
    pub signature: Signature,
}

atomos_error::error! {
    /// How a header is not `SigV4`'s.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Malformed {
        /// Longer than 4096 bytes.
        #[error("an Authorization header is at most 4096 bytes")]
        Long,
        /// Not `AWS4-HMAC-SHA256 Credential=..., SignedHeaders=..., Signature=...`.
        #[error(
            "an Authorization header is AWS4-HMAC-SHA256 Credential=..., SignedHeaders=..., Signature=..."
        )]
        Shape,
        /// The credential is not `SigV4`'s.
        #[error("its credential is not SigV4's")]
        Credential(#[source] credential::Malformed),
        /// The signed headers are not `SigV4`'s.
        #[error("its signed headers are not SigV4's")]
        SignedHeaders(#[source] Unlisted),
        /// The signature is not 64 lower-case hexadecimal digits.
        #[error("its signature is not SigV4's")]
        Signature(#[source] Unwritten),
    }
}

impl Authorization {
    /// The header `text` writes. The algorithm is `AWS4-HMAC-SHA256`
    /// followed by spaces; the parts follow it in their order, apart by a
    /// comma and any spaces.
    ///
    /// # Errors
    ///
    /// [`Malformed`], naming what is not `SigV4`'s.
    pub fn read(text: &str) -> Result<Self, Malformed> {
        if text.len() > LONGEST {
            return Err(Malformed::Long);
        }
        let rest = text.strip_prefix(ALGORITHM).ok_or(Malformed::Shape)?;
        let rest = rest
            .strip_prefix(' ')
            .ok_or(Malformed::Shape)?
            .trim_start_matches(' ');
        let mut parts = rest.split(',').map(|part| part.trim_start_matches(' '));
        let (Some(credential), Some(signed_headers), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Malformed::Shape);
        };
        let credential = credential
            .strip_prefix("Credential=")
            .ok_or(Malformed::Shape)?;
        let signed_headers = signed_headers
            .strip_prefix("SignedHeaders=")
            .ok_or(Malformed::Shape)?;
        let signature = signature
            .strip_prefix("Signature=")
            .ok_or(Malformed::Shape)?;
        Ok(Self {
            credential: Credential::read(credential).map_err(Malformed::Credential)?,
            signed_headers: SignedHeaders::read(signed_headers)
                .map_err(Malformed::SignedHeaders)?,
            signature: Signature::read(signature.as_bytes()).map_err(Malformed::Signature)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Authorization, Malformed};
    use crate::signature::canonical::Unlisted;
    use crate::signature::credential;
    use crate::signature::key::Unwritten;

    const SIGNATURE: &str = "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41";

    #[test]
    fn aws_s_example_header_is_read_into_its_parts() {
        // Oracle: the S3 API reference's "Example: GET Object".
        let text = format!(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature={SIGNATURE}"
        );
        let read = Authorization::read(&text).expect("read");
        assert_eq!(read.credential.access_key(), "AKIAIOSFODNN7EXAMPLE");
        assert_eq!(
            read.signed_headers.to_string(),
            "host;range;x-amz-content-sha256;x-amz-date"
        );
        assert_eq!(read.signature.to_string(), SIGNATURE);
        // The spaced form SDKs write reads the same.
        let spaced = text.replace(',', ", ").replacen(' ', "  ", 1);
        assert_eq!(Authorization::read(&spaced), Ok(read));
    }

    #[test]
    fn each_way_a_header_is_not_sigv4_s_is_named() {
        // Partition: the shape, then each part. Oracle: SigV4's header.
        let credential = "AKID/20130524/us-east-1/s3/aws4_request";
        for (text, refusal) in [
            (
                format!(
                    "AWS4-HMAC-SHA256Credential={credential},SignedHeaders=host,Signature={SIGNATURE}"
                ),
                Malformed::Shape,
            ),
            (format!("AWS AKID:{SIGNATURE}"), Malformed::Shape),
            (
                format!("AWS4-HMAC-SHA256 Credential={credential},SignedHeaders=host"),
                Malformed::Shape,
            ),
            (
                format!(
                    "AWS4-HMAC-SHA256 Credential={credential},SignedHeaders=host,Signature={SIGNATURE},x"
                ),
                Malformed::Shape,
            ),
            (
                format!(
                    "AWS4-HMAC-SHA256 SignedHeaders=host,Credential={credential},Signature={SIGNATURE}"
                ),
                Malformed::Shape,
            ),
            (
                format!(
                    "AWS4-HMAC-SHA256 Credential={credential},Headers=host,Signature={SIGNATURE}"
                ),
                Malformed::Shape,
            ),
            (
                format!(
                    "AWS4-HMAC-SHA256 Credential={credential},SignedHeaders=host,Sig={SIGNATURE}"
                ),
                Malformed::Shape,
            ),
            (
                format!(
                    "AWS4-HMAC-SHA256 Credential=AKID/20130524,SignedHeaders=host,Signature={SIGNATURE}"
                ),
                Malformed::Credential(credential::Malformed::Parts),
            ),
            (
                format!(
                    "AWS4-HMAC-SHA256 Credential={credential},SignedHeaders=x-amz-date;host,Signature={SIGNATURE}"
                ),
                Malformed::SignedHeaders(Unlisted::Order),
            ),
            (
                format!(
                    "AWS4-HMAC-SHA256 Credential={credential},SignedHeaders=host,Signature={}",
                    SIGNATURE.to_uppercase()
                ),
                Malformed::Signature(Unwritten),
            ),
            (
                format!(
                    "AWS4-HMAC-SHA256 Credential={credential},SignedHeaders=host,Signature={SIGNATURE}{}",
                    " ".repeat(4096)
                ),
                Malformed::Long,
            ),
        ] {
            assert_eq!(Authorization::read(&text), Err(refusal), "{text}");
            assert_ne!(refusal.to_string(), "");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_header_written_from_its_parts_reads_back_to_them(
            key in "[A-Z0-9]{1,20}",
            names in proptest::collection::btree_set("[a-z][a-z0-9-]{0,10}", 1..6),
            signature in any::<[u8; 32]>(),
        ) {
            // Property: what an SDK writes is read to what it wrote.
            let names: Vec<String> = names.into_iter().collect();
            let text = format!(
                "AWS4-HMAC-SHA256 Credential={key}/20240229/us-east-1/s3/aws4_request, SignedHeaders={}, Signature={}",
                names.join(";"),
                atomos_hexadecimal::encode(signature)
            );
            let read = Authorization::read(&text).expect("read");
            prop_assert_eq!(read.credential.access_key(), key.as_str());
            prop_assert_eq!(read.signed_headers.names().collect::<Vec<_>>(), names.iter().map(String::as_str).collect::<Vec<_>>());
            prop_assert_eq!(read.signature.to_string(), atomos_hexadecimal::encode(signature));
        }
    }
}
