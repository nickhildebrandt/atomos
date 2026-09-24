// SPDX-License-Identifier: Apache-2.0

//! The test harness: QEMU, the level hierarchy and expectation checking.
//!
//! Level 1 is never proof on its own. Everything exposing a port, a user or a file
//! is proven at level 3 or 4 against a running system (§7).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod qemu;
