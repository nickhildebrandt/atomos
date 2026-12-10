// SPDX-License-Identifier: Apache-2.0

//! Fetching and unpacking container images.
//!
//! The only place in the workspace with network load, and therefore the only place
//! an async runtime may live — and it does not cross this crate's boundary (§14).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod archive;
pub mod challenge;
pub mod client;
pub mod digest;
pub mod layer;
pub mod manifest;
pub mod reference;
pub mod tar;

pub use client::Client;

/// Text a registry wrote, as a terminal may be shown it: every control
/// character escaped, everything else as it came.
///
/// A registry is somebody else's server, and what it says reaches the
/// operator's terminal in an error. An escape sequence in it would be the
/// registry driving that terminal -- its title, its clipboard, what is on the
/// screen.
pub(crate) fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control() {
            out.extend(character.escape_default());
        } else {
            out.push(character);
        }
    }
    out
}
pub use digest::Digest;
pub use manifest::{Document, Index, Manifest};
pub use reference::{Reference, Version};
