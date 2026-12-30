// SPDX-License-Identifier: Apache-2.0

//! The hypervisor a machine under test runs on: where Debian installs QEMU
//! and its firmware, the [`machine`] described once, told to QEMU and
//! started on it, the [`variables`] its firmware starts with, the [`tpm`]
//! every machine has, the [`monitor`] it is asked over, QMP, its
//! [`serial`] line followed as QEMU writes it, the [`directory`] it is
//! started in, which its sockets are named in, the [`verdict`] its kernel
//! says of Secure Boot, held to what its variables say, and its
//! [`launch`]: the machine started with its TPM, and the one wait for what
//! it says. One kind of machine it starts is no atomos machine, and named
//! so: a [`foreign`] host, a vendor's cloud image the CI's rehearsals start.
//!
//! ## Why it is a crate of its own
//!
//! Two sides start a machine on it and they do not know each other:
//! `atomos test`, under the ninth granted exception (§15.9), and the
//! acceptance tests' harness, `atomos-testkit`. The product may not link the
//! harness (§5d rule 3), so what both need is the product's, here, and the
//! harness uses it. Of this project it depends on `atomos-syscall`, with
//! `atomos-syscall-process` for the error number its calls fail with and a
//! process's ID, for the kernel's word on a running QEMU: its start with
//! exactly the descriptors it is handed and a pidfd of it, its end, and its
//! serial line's log as QEMU writes it; and on `atomos-namespace`, which
//! names its ports and the firmware's files (decision 0319).
//!
//! It starts a machine's programs, and nothing else: [`launch::launch`] is
//! the one launch of a machine, which `atomos test` (§15.9) and the
//! harness's driver both ask for -- its TPM manufactured and emulated by
//! the absolute paths and the words [`tpm`] says, then QEMU started by
//! [`machine::Machine::started`], the one start of a machine's hypervisor:
//! by QEMU's absolute path, a name no other module has, never along `PATH`,
//! told what a machine is by [`machine::Machine::arguments`] alone, the one
//! place in the project QEMU's options are written, and handed the sockets
//! it serves (roadmap M0.265). What the machine says both sides wait for by
//! [`launch::Launched::watch`] alone.

#![forbid(unsafe_code)]

pub mod directory;
pub mod foreign;
pub mod launch;
pub mod machine;
pub mod monitor;
pub mod serial;
pub mod tpm;
pub mod variables;
pub mod verdict;

/// The firmware built for Secure Boot, read-only: Debian's `ovmf` with no
/// shell, keeping its variables where only its system management mode
/// writes them -- so on QEMU's Q35 machine with that mode, and with its
/// flash secure. It enforces Secure Boot where its variables enrol keys:
/// the store [`variables::enrolled`] writes.
pub const SECURE_FIRMWARE: &str = "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd";

/// The variables of the firmware as Debian ships them: an empty store,
/// which enrols nothing -- and which no atomos machine starts on: each
/// starts on what [`variables::enrolled`] makes of it (decision 0063). A
/// [`foreign`] host alone starts on it as it is, its firmware in setup
/// mode, as the system it runs is signed by no key of a project's.
pub const VARIABLES: &str = "/usr/share/OVMF/OVMF_VARS_4M.fd";
