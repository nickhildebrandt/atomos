// SPDX-License-Identifier: Apache-2.0

//! The part of PID 1 that decides, without a syscall in it: the kernel command
//! line, read the way the kernel reads it, and the names and paths the program
//! acts on. Beside it, the medium written in place, which does make its
//! calls here: a device read and written past the page cache ([`direct`]),
//! the one way the installer and the updater write an image onto a device,
//! through the one FAT implementation's medium ([`atomos_fat::medium`]).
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
pub mod emergency;
pub mod esp;
pub mod host;
pub mod layers;
pub mod measurement;
pub mod peripherals;
pub mod policy;
pub mod sealed_key;
pub mod slot;
pub mod verity;

/// A line for the kernel's log, made where a part of PID 1 meets what it
/// says and written later by the program's `say`: its priority and its
/// text. `atomos-init` alone writes the kernel's log, before journald runs:
/// the log keeps no place of the source and takes no message of the
/// journal's catalogue, so neither goes with the line, and no share of the
/// journal's limit is counted by it (decision 0256 §3, amended 2026-12-28).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logged {
    /// How much it matters.
    pub priority: atomos_journal::Priority,
    /// What it says.
    pub text: String,
}

impl Logged {
    /// `text` at `priority`.
    #[must_use]
    pub fn new(priority: atomos_journal::Priority, text: impl Into<String>) -> Self {
        Self {
            priority,
            text: text.into(),
        }
    }
}
