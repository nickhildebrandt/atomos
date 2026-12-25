// SPDX-License-Identifier: Apache-2.0

//! The chain of a signed `aws-chunked` body's signatures: each chunk's
//! signature is made over the one before it, the first over the
//! request's own, and the trailer's over the last chunk's (AWS's
//! "Signature calculations for the Authorization header: transferring
//! payload in multiple chunks", and "... including trailing headers").
//! Follows s3s 0.17.0's `src/stream/aws_chunked_stream.rs` (its signing
//! context), rewritten after main 81dccd0's `s3s-chunked/src/sign.rs`:
//! a signature compared in constant time, the chain moved on only by a
//! signature that held.

use atomos_cryptography::digest;

use crate::chunked::Error;
use crate::signature::{Seed, Signature, SigningKey};

/// What a chunk's string to sign begins with.
const CHUNK: &str = "AWS4-HMAC-SHA256-PAYLOAD";

/// What the trailer's string to sign begins with.
const TRAILER: &str = "AWS4-HMAC-SHA256-TRAILER";

/// The SHA-256 of nothing, in hexadecimal: the line a chunk's string to
/// sign holds where a header's hash would be.
const NOTHING: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// A chain as a body is decoded along it.
#[derive(Debug)]
pub(crate) struct Links {
    /// The key.
    key: SigningKey,
    /// The time and the scope, each followed by a line feed: what every
    /// string to sign holds after its first line.
    context: String,
    /// The last signature that held.
    previous: Signature,
}

impl Links {
    /// The chain's start.
    pub(crate) fn new(seed: Seed) -> Self {
        Self {
            context: format!("{}\n{}\n", seed.date, seed.scope),
            key: seed.key,
            previous: seed.signature,
        }
    }

    /// Whether `signature` is the signature of the chunk `bytes`, the
    /// `chunk`th of the body: where it is, the chain moves on to it.
    ///
    /// # Errors
    ///
    /// [`Error::ChunkSignature`] where it is not, and [`Error::Signing`]
    /// where the key would not sign.
    pub(crate) fn chunk(
        &mut self,
        chunk: u64,
        bytes: &[u8],
        signature: &Signature,
    ) -> Result<(), Error> {
        let hash = hex::encode(digest::standard(digest::Standard::AwsSignatureV4, bytes));
        let made = self.signed(CHUNK, &format!("{NOTHING}\n{hash}"))?;
        if made != *signature {
            return Err(Error::ChunkSignature { chunk });
        }
        self.previous = made;
        Ok(())
    }

    /// Whether `signature` is the signature of a trailer whose canonical
    /// form is `canonical`.
    ///
    /// # Errors
    ///
    /// [`Error::TrailerSignature`] where it is not, and [`Error::Signing`]
    /// where the key would not sign.
    pub(crate) fn trailer(&self, canonical: &[u8], signature: &Signature) -> Result<(), Error> {
        let hash = hex::encode(digest::standard(
            digest::Standard::AwsSignatureV4,
            canonical,
        ));
        if self.signed(TRAILER, &hash)? == *signature {
            Ok(())
        } else {
            Err(Error::TrailerSignature)
        }
    }

    /// The signature of the string to sign that begins with `algorithm`
    /// and ends with `hashes`, over the previous signature.
    fn signed(&self, algorithm: &str, hashes: &str) -> Result<Signature, Error> {
        let text = format!("{algorithm}\n{}{}\n{hashes}", self.context, self.previous);
        Ok(self.key.sign(text.as_bytes())?)
    }
}
