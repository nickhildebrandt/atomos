// SPDX-License-Identifier: Apache-2.0

//! The hypervisor a machine under test runs on: where Debian installs QEMU
//! and its firmware, the [`machine`] described once and told to QEMU, the
//! [`variables`] its firmware starts with, the [`tpm`] every machine has and
//! the [`tpm_commands`] it was given, the [`monitor`] it is asked over,
//! QMP, its [`serial`] line followed as QEMU writes it, the [`directory`]
//! it is started in, which its sockets are named in, the [`verdict`] its
//! kernel says of Secure Boot, held to what its variables say, and the
//! [`reservation`] of the memory machines are given, held while they run
//! where their run admits machines by what they are given; a recorded
//! disk's [`write_log`], every write, flush and discard its device handed
//! QEMU, and the disk rebuilt from it to each point a power cut may leave
//! it at; and in a measured run the [`share`] each machine keeps its
//! coverage counters on.
//!
//! ## Why it is a crate of its own
//!
//! Two sides start a machine on it and they do not know each other:
//! `atomos test`, under the ninth granted exception (§15.9), and the
//! acceptance tests' harness, `atomos-testkit`. The product may not link the
//! harness (§5d rule 3), so what both need is the product's, here, and the
//! harness uses it. Of this project it depends on `atomos-namespace`,
//! which names its ports and the firmware's files (decision 0319), on
//! `atomos-dbus`, whose writer says its monitors' bus, on
//! `atomos-event-loop`, whose one loop a wait on a running QEMU blocks in --
//! its serial line's log and its daemon's transcript written, told by the
//! loop's one watch of the file system, and its end, by its pidfd -- and on
//! `atomos-syscall`, which reads away what else the wait listens to and
//! by which a measured machine's [`share`] is copied.
//!
//! It starts nothing: the one file that starts QEMU and its TPM for `atomos
//! test` is `atomos-cli`'s, and the harness's driver is the harness's. Both
//! start them by the absolute paths here and never along `PATH`, and both
//! tell QEMU what a machine is by [`machine::Machine::arguments`] alone --
//! the one place in the project QEMU's options are written.

#![forbid(unsafe_code)]

pub mod directory;
pub mod machine;
pub mod monitor;
pub mod reservation;
pub mod serial;
pub mod share;
pub mod tpm;
pub mod tpm_commands;
pub mod variables;
pub mod verdict;
pub mod write_log;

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
