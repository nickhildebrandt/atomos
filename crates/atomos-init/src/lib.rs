// SPDX-License-Identifier: Apache-2.0

//! The part of PID 1 that decides, without a syscall in it: the kernel command
//! line, read the way the kernel reads it, and the names and paths the program
//! acts on. Beside it, the media written in place, which do make their
//! calls here: the ESP's ([`esp::medium`]), and a device read and written
//! past the page cache ([`direct`]), the one way the installer and the
//! updater write an image onto a device.
//!
//! A library beside the program so that the fuzz crate can link the parser
//! (Q-102): the command line is a parser boundary (§7), and a program is
//! something a fuzz target cannot link. The program is `main.rs`, and its
//! system calls, through atomos-syscall, stay there -- the media's alone
//! excepted. No other crate links it (§5d rule 4, archreview-r1 A8): what
//! PID 1 shares with the build and the updater -- the boot disk's formats
//! and the words of a start -- is `atomos_boot_disk`'s, and the decision
//! which interface of a USB device gets its driver `atomos_usb_admission`'s,
//! both crates of their own. What another crate still takes from here is
//! named, with the block that ends it, in `ci/program-libraries.tsv`.

#![forbid(unsafe_code)]

pub mod arrival;
pub mod boot;
pub mod direct;
pub mod esp;
pub mod host;
pub mod layers;
pub mod policy;
pub mod sealed_key;
pub mod verity;
