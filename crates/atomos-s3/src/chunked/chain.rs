// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s-chunked`: `crates/s3s-chunked/src/sign.rs`; the chain moved on
//! only by a signature its signer judged to hold.
//!
//! The chain of a signed `aws-chunked` body's signatures: each chunk's
//! signature is made over the one before it, the first over the
//! request's own, and the trailer's over the last chunk's (AWS's
//! "Signature calculations for the Authorization header: transferring
//! payload in multiple chunks", and "... including trailing headers").
//! Each link is a chunk's or the trailer's digest, judged by the chain's
//! [`Signer`]: the decoder holds no key.

use atomos_cryptography::digest;

use crate::chunked::Error;
use crate::signature::{Chain, Link, Signature, Signer, Verdict};

/// A chain as a body is decoded along it.
#[derive(Debug)]
pub(crate) struct Links<S> {
    /// The chain, and who judges its links.
    chain: Chain<S>,
}

impl<S: Signer> Links<S> {
    /// The chain's start.
    pub(crate) fn new(chain: Chain<S>) -> Self {
        Self { chain }
    }

    /// Whether `signature` is the signature of the chunk `bytes`, the
    /// `chunk`th of the body: where it is, the chain moves on to it.
    ///
    /// # Errors
    ///
    /// [`Error::ChunkSignature`] where it is not, and [`Error::Unjudged`]
    /// where the signer gave no verdict.
    pub(crate) fn chunk(
        &mut self,
        chunk: u64,
        bytes: &[u8],
        signature: &Signature,
    ) -> Result<(), Error> {
        let digest = digest::standard(digest::Standard::AwsSignatureV4, bytes);
        match self.chain.step(Link::Chunk(digest), *signature)? {
            Verdict::Holds => Ok(()),
            Verdict::Differs | Verdict::UnknownAccessKey => Err(Error::ChunkSignature { chunk }),
        }
    }

    /// Whether `signature` is the signature of a trailer whose canonical
    /// form is `canonical`.
    ///
    /// # Errors
    ///
    /// [`Error::TrailerSignature`] where it is not, and
    /// [`Error::Unjudged`] where the signer gave no verdict.
    pub(crate) fn trailer(&mut self, canonical: &[u8], signature: &Signature) -> Result<(), Error> {
        let digest = digest::standard(digest::Standard::AwsSignatureV4, canonical);
        match self.chain.step(Link::Trailer(digest), *signature)? {
            Verdict::Holds => Ok(()),
            Verdict::Differs | Verdict::UnknownAccessKey => Err(Error::TrailerSignature),
        }
    }
}
