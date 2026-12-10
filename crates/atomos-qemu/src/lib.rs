// SPDX-License-Identifier: Apache-2.0

//! The hypervisor a machine under test runs on: where Debian installs QEMU
//! and its firmware, and the [`monitor`] it is asked over, QMP.
//!
//! ## Why it is a crate of its own
//!
//! Two sides start a machine on it and they do not know each other:
//! `atomos test`, under the ninth granted exception (§15.9), and the
//! acceptance tests' harness, `atomos-testkit`. The product may not link the
//! harness (§5d rule 3), so what both need is the product's, here, and the
//! harness uses it. It depends on nothing of this project.
//!
//! It starts nothing: the one file that starts QEMU for `atomos test` is
//! `atomos-cli`'s, and the harness's driver is the harness's. Both start it
//! by the absolute path below and never along `PATH`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod monitor;

/// QEMU, where Debian's `qemu-system-x86` installs it.
pub const QEMU: &str = "/usr/bin/qemu-system-x86_64";

/// The firmware, read-only: Debian's `ovmf`, without Secure Boot enforced.
pub const FIRMWARE: &str = "/usr/share/OVMF/OVMF_CODE_4M.fd";

/// The variables of [`FIRMWARE`], which a machine writes and so gets a copy
/// of.
pub const VARIABLES: &str = "/usr/share/OVMF/OVMF_VARS_4M.fd";
