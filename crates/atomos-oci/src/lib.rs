// SPDX-License-Identifier: Apache-2.0

//! Fetching container images by digest from their registries (Q-377), and
//! the one fetch scheduler every file a build takes from the network goes
//! through (PF-3); and writing atomos's own service images on atomos's own
//! base layer (Q-401 as D-20261225-0911 amends it): its two parts, both
//! its own code and no external tool.
//!
//! The only place in the workspace with network load, synchronous as the rest is
//! and every wait bounded: no async runtime is linked anywhere (§14,
//! `ci/owners.tsv`).

#![forbid(unsafe_code)]

pub mod bases;
pub mod challenge;
pub mod client;
pub mod digest;
pub mod fetch;
pub mod image;
pub mod layer;
pub mod local;
pub mod manifest;
pub mod reference;
pub mod token;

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
