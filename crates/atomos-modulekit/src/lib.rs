// SPDX-License-Identifier: Apache-2.0

//! The contract a module is written against.
//!
//! This crate knows no concrete module. The moment it does, the SDK and its
//! consumers become one unit and third-party modules become impossible (§5).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod build;
pub mod builds;
pub mod effects;
pub mod images;
pub mod limit;
pub mod material;
pub mod module;
pub mod registry;
pub mod rootfs;
pub mod sandbox;
pub mod sources;
pub mod step;
pub mod upstream;
pub mod written;

pub use build::Build;
pub use effects::{Place, Places};
pub use limit::Limit;
pub use material::Generated;
pub use module::{Error, Module};
pub use registry::Registry;
pub use rootfs::Rootfs;
pub use sandbox::Sandbox;
pub use sources::{Need, Sources};
pub use step::Step;
pub use upstream::Upstream;
pub use written::Written;

/// An error and every cause under it, as one line.
///
/// For the places an error stops being an error and becomes text — a sandbox's
/// refusal, a cache's complaint in the build report. An error says its cause
/// once, and in `source()` when the cause is an error (§6), so the error's own
/// message alone leaves out why.
#[must_use]
pub fn said(error: &dyn std::error::Error) -> String {
    let mut line = error.to_string();
    let mut cause = error.source();
    while let Some(next) = cause {
        line.push_str(": ");
        line.push_str(&next.to_string());
        cause = next.source();
    }
    line
}
