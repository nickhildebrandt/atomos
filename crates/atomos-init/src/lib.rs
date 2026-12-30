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
//! excepted.

#![forbid(unsafe_code)]

pub mod arrival;
pub mod boot;
pub mod direct;
pub mod esp;
pub mod host;
pub mod host_identity;
pub mod layers;
pub mod measurement;
pub mod peripherals;
pub mod policy;
pub mod sealed_key;
pub mod sealing;
pub mod slot;
pub mod verity;
