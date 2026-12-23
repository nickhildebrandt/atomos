// SPDX-License-Identifier: Apache-2.0

//! The part of PID 1 that decides, without a syscall in it: the kernel command
//! line, read the way the kernel reads it, and the names and paths the program
//! acts on.
//!
//! A library beside the program so that the fuzz crate can link the parser
//! (Q-102): the command line is a parser boundary (§7), and a program is
//! something a fuzz target cannot link. The program is `main.rs`, and its
//! system calls, through atomos-syscall, stay there.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod arc;
pub mod boot;
pub mod connections;
pub mod esp;
pub mod host;
pub mod peripherals;
pub mod policy;
pub mod sealed_key;
pub mod slot;
pub mod verity;
