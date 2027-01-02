// SPDX-License-Identifier: Apache-2.0

//! SigV4's parts as `atomos-s3` reads them from a request anyone sends
//! (decision 0348, roadmap M23.1; none fuzzed upstream at s3s 0.17.0): the
//! input's first byte names the reader -- `X-Amz-Date`, a credential, an
//! `Authorization` header, a presigned URL's query,
//! `x-amz-content-sha256`, the names `x-amz-trailer` declares or a list of
//! signed headers -- and the rest is its text. Each ends in a value or a
//! refusal, never in a panic, and a value read is written back as the very
//! text it was read from, where its form has one writing.
//!
//! Checksums: none: the parts read are those SigV4's signature is checked
//! from, read before it is.

use atomos_s3::signature::{
    AmzDate, Authorization, ContentSha256, Credential, Presigned, SignedHeaders, Trailers,
};
use atomos_uri::Query;

/// One run: the text read by the reader its first byte names.
fn exercise(data: &[u8]) {
    let Some((&which, text)) = data.split_first() else {
        return;
    };
    match which % 7 {
        0 => {
            if let Ok(date) = AmzDate::read(text) {
                assert_eq!(date.to_string().as_bytes(), text, "a date writes its text");
            }
        }
        1 => {
            if let Ok(text) = std::str::from_utf8(text)
                && let Ok(credential) = Credential::read(text)
            {
                assert_eq!(credential.to_string(), text, "a credential writes its text");
            }
        }
        2 => {
            if let Ok(text) = std::str::from_utf8(text)
                && let Ok(read) = Authorization::read(text)
            {
                let written = format!(
                    "AWS4-HMAC-SHA256 Credential={},SignedHeaders={},Signature={}",
                    read.credential, read.signed_headers, read.signature
                );
                assert_eq!(
                    Authorization::read(&written),
                    Ok(read),
                    "a header reads as written"
                );
            }
        }
        3 => {
            if let Ok(text) = std::str::from_utf8(text)
                && let Ok(query) = Query::read(text)
                && let Ok(Some(presigned)) = Presigned::read(&query)
            {
                assert!(
                    (1..=atomos_s3::signature::LONGEST_VALIDITY).contains(&presigned.validity),
                    "a validity read is within SigV4's week"
                );
            }
        }
        4 => {
            if let Ok(ContentSha256::Digest(digest)) = ContentSha256::read(text) {
                assert_eq!(
                    atomos_hexadecimal::encode(digest).as_bytes(),
                    text,
                    "a digest writes its text"
                );
            }
        }
        5 => {
            if let Ok(text) = std::str::from_utf8(text)
                && let Ok(declared) = Trailers::read(text)
            {
                let names = declared.into_names();
                assert!(
                    (1..=atomos_s3::signature::MOST_TRAILERS).contains(&names.len()),
                    "a declaration names one to eight headers"
                );
                assert_eq!(
                    Trailers::read(&names.join(",")).map(Trailers::into_names),
                    Ok(names),
                    "a declaration reads as its names written"
                );
            }
        }
        _ => {
            if let Ok(text) = std::str::from_utf8(text)
                && let Ok(signed) = SignedHeaders::read(text)
            {
                assert_eq!(signed.to_string(), text, "a list writes its text");
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
