// SPDX-License-Identifier: Apache-2.0

//! Fetching and unpacking container images.
//!
//! The only place in the workspace with network load, and therefore the only place
//! an async runtime may live — and it does not cross this crate's boundary (§14).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod challenge;
pub mod client;
pub mod digest;
pub mod layer;
pub mod manifest;
pub mod reference;

pub use client::Client;
pub use digest::Digest;
pub use manifest::{Document, Index, Manifest};
pub use reference::{Reference, Version};
