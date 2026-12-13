// SPDX-License-Identifier: Apache-2.0

//! The hypervisor a machine under test runs on: where Debian installs QEMU
//! and its firmware, the [`variables`] that firmware starts with, and the
//! [`monitor`] it is asked over, QMP.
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
pub mod variables;

/// QEMU, where Debian's `qemu-system-x86` installs it.
pub const QEMU: &str = "/usr/bin/qemu-system-x86_64";

/// The firmware, read-only: Debian's `ovmf`, without Secure Boot enforced
/// -- which no machine `atomos test` starts is (decision 0062); the
/// acceptance tests' harness boots the small images it makes itself on it.
pub const FIRMWARE: &str = "/usr/share/OVMF/OVMF_CODE_4M.fd";

/// The firmware built for Secure Boot, read-only: Debian's `ovmf` with no
/// shell, keeping its variables where only its system management mode
/// writes them -- so on QEMU's Q35 machine with that mode, and with its
/// flash secure. It enforces Secure Boot where its variables enrol keys:
/// the store [`variables::enrolled`] writes.
pub const SECURE_FIRMWARE: &str = "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd";

/// The variables of both firmwares as Debian ships them: an empty store,
/// which enrols nothing -- a machine writes its own copy of it, or of what
/// [`variables::enrolled`] makes of it.
pub const VARIABLES: &str = "/usr/share/OVMF/OVMF_VARS_4M.fd";
