// SPDX-License-Identifier: Apache-2.0

//! The contract a module is written against.
//!
//! This crate knows no concrete module. The moment it does, the SDK and its
//! consumers become one unit and third-party modules become impossible (§5).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod build;
pub mod material;
pub mod module;
pub mod registry;
pub mod rootfs;
pub mod sandbox;
pub mod sources;
pub mod step;
pub mod written;

pub use build::Build;
pub use material::Generated;
pub use module::{Error, Module};
pub use registry::Registry;
pub use rootfs::Rootfs;
pub use sandbox::Sandbox;
pub use sources::{Need, Sources};
pub use step::Step;
pub use written::Written;
