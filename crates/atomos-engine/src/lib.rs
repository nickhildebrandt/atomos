// SPDX-License-Identifier: Apache-2.0

//! Plan derivation, cache keys, the run loop, the build sandbox and what a build
//! delivers.
//!
//! The spine of the build. Synchronous throughout: it waits on processes, not on
//! sockets (§14).

#![forbid(unsafe_code)]

pub mod accounting;
pub mod actions;
pub mod audit;
pub mod base;
pub mod bootstrap;
pub mod build;
pub mod carried;
mod commands;
pub mod containers;
pub mod contamination;
pub mod content;
pub mod deb;
pub mod deliver;
pub mod derived;
pub mod desktop;
pub mod disabled;
pub mod download;
pub mod ecosystem;
pub mod edges;
pub mod environment;
mod executor;
pub mod facility;
pub mod git_object;
pub mod grounds;
pub mod holder;
pub mod host;
pub mod image_caches;
pub mod images;
pub mod index;
pub mod jobs;
pub mod kernel_set;
pub mod keys;
pub mod layer;
pub mod line;
pub mod local_image;
pub mod lock;
pub mod manifest;
pub mod manual;
pub mod material;
pub mod measured;
pub mod mirror;
pub mod miss;
pub mod moment;
pub mod needs;
pub mod openpgp;
mod order;
pub mod outputs;
pub mod pcr_policy;
pub mod peers;
pub mod plan;
pub mod pool;
pub mod programs;
pub mod progress;
pub mod recorded;
mod registries;
pub mod release;
pub mod requirement;
pub mod resident;
pub mod resolve;
pub mod run;
pub mod sandbox;
pub mod sbom;
pub mod secure_boot;
pub mod signing;
pub mod snapshot;
pub mod spent;
pub mod standalone;
pub mod store;
pub(crate) mod supply;
pub mod tagged;
pub mod taken;
pub mod tmpfiles;
pub mod tooling;
mod tree;
mod udev;
mod units;
mod unprivileged;
pub mod upstream;
pub mod variables;
pub mod watchdog;
pub mod world;

/// Computed by the build script from the source that runs a step, and the
/// rest of what the engine keeps between builds.
mod epoch {
    include!(concat!(env!("OUT_DIR"), "/epoch.rs"));
}
