// SPDX-License-Identifier: Apache-2.0

//! The contract a module is written against.
//!
//! This crate knows no concrete module. The moment it does, the SDK and its
//! consumers become one unit and third-party modules become impossible (§5).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod build;
pub mod download;
pub mod effects;
pub mod facility;
pub mod instances;
pub mod limit;
pub mod material;
pub mod module;
pub mod packages;
pub mod registry;
pub mod rootfs;
pub mod sandbox;
pub mod sources;
pub mod step;
pub mod upstream;
pub mod written;
