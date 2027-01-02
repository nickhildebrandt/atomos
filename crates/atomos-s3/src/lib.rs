// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The S3 protocol as atomos serves it, adopted from s3s (decision 0348):
//! everything of a request that is read and verified without input or
//! output, so that the service layer above it (roadmap M23.1, part 2)
//! chooses how bytes arrive and this crate never does. It is adopted ahead
//! of the code that will call it: no product crate depends on it but
//! `atomos-s3-keys`, which nothing calls yet, its fuzz targets link it,
//! ci/dependency-direction.tsv's row of `atomos-s3` ("The S3 protocol,
//! adopted from s3s") admits it, and the service layer of roadmap row
//! M23.1, part 2, is the code that will call it.
//!
//! - [`signature`]: `SigV4`, in an `Authorization` header or in a presigned
//!   URL's query, read holding no key and judged by a signer, the one
//!   place a key is held -- in a process of its own where the service runs
//!   (`atomos-s3-keys`) --, with the refusals that make a request either
//!   fully signed or not served.
//! - [`chunked`]: an `aws-chunked` body, pushed through a decoder that
//!   releases no byte of a signed chunk before its signature held and holds
//!   no more of it than its bound.
//! - [`range`], [`etag`], [`address`] and [`encoded_words`]: a header's
//!   `Range`, its entity tags, a request's bucket and key, and a metadata
//!   value's RFC 2047 words.
//! - [`bodies`]: the XML bodies a client sends, read by the one XML reader.
//! - [`operation`]: the operations generated from AWS's model, every one
//!   atomos does not serve refused by name.

#![forbid(unsafe_code)]

pub mod address;
pub mod bodies;
pub mod chunked;
pub mod encoded_words;
pub mod etag;
pub mod operation;
pub mod range;
pub mod signature;

// An instant as the workspace counts time (decision 0107), which
// `signature::verify` judges a request's time against.
pub use jiff::Timestamp;
