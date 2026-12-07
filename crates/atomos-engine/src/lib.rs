// SPDX-License-Identifier: Apache-2.0

//! Plan derivation, cache keys, the run loop, the build sandbox and what a build
//! delivers.
//!
//! The spine of the build. Synchronous throughout: it waits on processes, not on
//! sockets (§14).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod audit;
pub mod bootstrap;
pub mod build;
pub mod builds;
pub mod deb;
pub mod deliver;
mod der;
pub mod images;
pub mod index;
pub mod integrity;
pub mod keys;
pub mod layer;
pub mod lock;
pub mod manifest;
pub mod material;
mod moment;
pub mod openpgp;
mod order;
pub mod outputs;
pub mod peers;
pub mod plan;
pub mod progress;
pub mod rescue;
pub mod run;
pub mod runtimes;
pub mod sandbox;
pub mod sbom;
pub mod secure_boot;
pub mod store;
pub mod upstream;
pub mod variables;
pub mod version;
pub mod watchdog;
pub mod world;
pub mod zip;

/// Computed by the build script from the source that folds the base image and
/// the source that runs a step.
mod epoch {
    include!(concat!(env!("OUT_DIR"), "/epoch.rs"));
}

pub use build::Built;
pub use plan::{Plan, Planned};
pub use run::Report;
