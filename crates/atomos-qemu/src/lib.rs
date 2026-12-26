// SPDX-License-Identifier: Apache-2.0

//! The hypervisor a machine under test runs on: where Debian installs QEMU
//! and its firmware, the [`machine`] described once, told to QEMU and
//! started on it, the [`variables`] its firmware starts with, the [`tpm`]
//! every machine has, the [`monitor`] it is asked over, QMP, its
//! [`serial`] line followed as QEMU writes it, the [`directory`] it is
//! started in, which its sockets are named in, the [`verdict`] its kernel
//! says of Secure Boot, held to what its variables say, and the
//! [`reservation`] of the memory machines are given, held while they run
//! where their run admits machines by what they are given; and, on the
//! virtual clock, the world's clock kept to its own ([`timekeeping`]).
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
//! It starts QEMU, and nothing else: [`machine::Machine::started`] is the
//! one start of a machine's hypervisor, which `atomos test`'s one file that
//! starts its programs (§15.9) and the harness's driver both ask for -- by
//! QEMU's absolute path, a name no other module has, never along `PATH`,
//! told what a machine is by [`machine::Machine::arguments`] alone, the one
//! place in the project QEMU's options are written, and handed the sockets
//! it serves (roadmap M0.265). Its TPM those sides start themselves, by the
//! absolute paths and the words [`tpm`] says.

#![forbid(unsafe_code)]

pub mod directory;
pub mod machine;
pub mod monitor;
pub mod reservation;
pub mod serial;
pub mod timekeeping;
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
/// which enrols nothing -- and which no machine starts on: each starts on
/// what [`variables::enrolled`] makes of it (decision 0063).
pub const VARIABLES: &str = "/usr/share/OVMF/OVMF_VARS_4M.fd";
