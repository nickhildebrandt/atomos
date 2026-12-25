// SPDX-License-Identifier: Apache-2.0

//! The time service's measurements, behind the `real-world` feature (§5d
//! rule 33): those that ask services outside the host, in the module
//! `real_world`, which stage 3's `measurements` stage runs.

#![cfg(feature = "real-world")]

mod common;

#[path = "measurements/real_world.rs"]
mod real_world;
