// SPDX-License-Identifier: Apache-2.0

//! The contract a module is written against.
//!
//! This crate knows no concrete module. The moment it does, the kit and its
//! modules become one unit, and a module can no longer be added beside the
//! others without changing the kit (§5).

#![forbid(unsafe_code)]

pub mod base;
pub mod boot_targets;
pub mod build;
pub mod declare;
pub mod download;
pub mod effects;
pub mod facility;
pub mod instances;
pub mod limit;
pub mod material;
pub mod migration;
pub mod module;
pub mod packages;
pub mod preset;
pub mod proofs;
pub mod recipes;
pub mod registry;
pub mod room;
pub mod rootfs;
pub mod sandbox;
pub mod sources;
pub mod step;
pub mod upstream;
pub mod written;
