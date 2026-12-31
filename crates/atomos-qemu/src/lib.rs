// SPDX-License-Identifier: Apache-2.0

//! The hypervisor a machine under test runs on: where Debian installs QEMU,
//! the [`firmware`] it starts -- atomos's own OVMF, as atomos's sysroot lays
//! it --, the [`machine`] described once and told to QEMU, the
//! [`variables`] its firmware starts with, the [`tpm`] every machine has and
//! the [`tpm_commands`] it was given, the [`monitor`] it is asked over,
//! QMP, its [`serial`] line followed as QEMU writes it, the [`directory`]
//! it is started in, which its sockets are named in, the [`verdict`] its
//! kernel says of Secure Boot, held to what its variables say, the
//! [`reservation`] of the memory machines are given, held while they run
//! where their run admits machines by what they are given; its
//! [`launch`]: the machine started with its TPM, and the one wait for what
//! it says; and a recorded disk's [`write_log`], every write, flush and
//! discard its device handed QEMU, and the disk rebuilt from it to each
//! point a power cut may leave it at; and, on the virtual clock, the
//! world's clock kept to its own ([`timekeeping`]).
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
//! loop's one watch of the file system, and its end, by its pidfd --, on
//! `atomos-syscall`, which reads away what else the wait listens to, on
//! `atomos-hardware-address` and `atomos-uuid`, the one card address and the
//! one UUID its cards and the firmware's GUIDs are held as (roadmap M3.339),
//! and on atomos's sysroot, whose pin a machine's firmware is held to; it
//! links nothing of the build side and not the harness.
//!
//! It starts a machine's programs, and nothing else: [`launch::launch`] is
//! the one launch of a machine, which `atomos test` (§15.9) and the
//! harness's driver both ask for -- its TPM manufactured and emulated by
//! the absolute paths and the words [`tpm`] says, then QEMU started by its
//! absolute path, never along `PATH`, told what a machine is by
//! [`machine::Machine::arguments`] alone, the one place in the project
//! QEMU's options are written. What the machine says both sides wait for
//! by [`launch::Launched::watch`] alone.

#![forbid(unsafe_code)]

pub mod directory;
pub mod firmware;
pub mod launch;
pub mod machine;
pub mod monitor;
pub mod reservation;
pub mod serial;
pub mod timekeeping;
pub mod tpm;
pub mod tpm_commands;
pub mod variables;
pub mod verdict;
pub mod write_log;
