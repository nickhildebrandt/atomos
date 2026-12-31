// SPDX-License-Identifier: Apache-2.0

//! The hypervisor a machine under test runs on: where Debian installs QEMU,
//! the [`firmware`] it starts -- atomos's own OVMF, as atomos's sysroot lays
//! it --, the [`machine`] described once and told to QEMU, the
//! [`variables`] its firmware starts with, the [`tpm`] every machine has and
//! the [`tpm_commands`] it was given, the [`monitor`] it is asked over,
//! QMP, its [`serial`] line followed as QEMU writes it, the [`directory`]
//! it is started in, which its sockets are named in, the [`verdict`] its
//! kernel says of Secure Boot, held to what its variables say, and the
//! [`reservation`] of the memory machines are given, held while they run
//! where their run admits machines by what they are given; and a recorded
//! disk's [`write_log`], every write, flush and discard its device handed
//! QEMU, and the disk rebuilt from it to each point a power cut may leave
//! it at.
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
//! loop's one watch of the file system, and its end, by its pidfd -- on
//! `atomos-syscall`, which reads away what else the wait listens to, and
//! on atomos's sysroot, whose pin a machine's firmware is held to; on no
//! crate of this project that starts or builds anything.
//!
//! It starts nothing: the one file that starts QEMU and its TPM for `atomos
//! test` is `atomos-cli`'s, and the harness's driver is the harness's. Both
//! start them by the absolute paths here and never along `PATH`, and both
//! tell QEMU what a machine is by [`machine::Machine::arguments`] alone --
//! the one place in the project QEMU's options are written.

#![forbid(unsafe_code)]

pub mod directory;
pub mod firmware;
pub mod machine;
pub mod monitor;
pub mod reservation;
pub mod serial;
pub mod tpm;
pub mod tpm_commands;
pub mod variables;
pub mod verdict;
pub mod write_log;
