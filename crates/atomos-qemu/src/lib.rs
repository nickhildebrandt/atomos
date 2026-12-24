// SPDX-License-Identifier: Apache-2.0

//! The hypervisor a machine under test runs on: where Debian installs QEMU
//! and its firmware, the [`machine`] described once and told to QEMU, the
//! [`variables`] its firmware starts with, the [`tpm`] every machine has,
//! the [`monitor`] it is asked over, QMP, the [`directory`] it is started
//! in, which its sockets are named in, and its [`launch`]: the machine
//! started, with its TPM.
//!
//! ## Why it is a crate of its own
//!
//! Two sides start a machine and they do not know each other: `atomos
//! test`, under the ninth granted exception (§15.9), and the acceptance
//! tests' harness, `atomos-testkit`. The product may not link the harness
//! (§5d rule 3), so what both need is the product's, here, and the harness
//! uses it.
//!
//! ## What it starts, and why here
//!
//! [`launch`] is the one file of the product that starts QEMU, `swtpm` and
//! `swtpm_setup` (§15.9), by the absolute paths here and never along
//! `PATH`, telling QEMU what a machine is by [`machine::Machine::arguments`]
//! alone -- the one place in the project QEMU's options are written. Both
//! sides start their machines through it, so that a machine is started one
//! way: its TPM as fresh as its disk, what QEMU says in the machine's own
//! log, every wait by the caller's measure. What a side does with a machine
//! once it runs -- `atomos test`'s rounds, the harness's screens and keys --
//! is that side's.

#![forbid(unsafe_code)]

pub mod directory;
pub mod launch;
pub mod machine;
pub mod monitor;
pub mod tpm;
pub mod variables;

/// The firmware built for Secure Boot, read-only: Debian's `ovmf` with no
/// shell, keeping its variables where only its system management mode
/// writes them -- so on QEMU's Q35 machine with that mode, and with its
/// flash secure. It enforces Secure Boot where its variables enrol keys:
/// the store [`variables::enrolled`] writes.
pub const SECURE_FIRMWARE: &str = "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd";

/// The variables of the firmware as Debian ships them: an empty store,
/// which enrols nothing -- and which no machine starts on: each starts on
/// what [`variables::enrolled`] makes of it (decision 0063).
pub const VARIABLES: &str = "/usr/share/OVMF/OVMF_VARS_4M.fd";
