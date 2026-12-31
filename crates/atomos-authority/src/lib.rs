// SPDX-License-Identifier: Apache-2.0

//! atomos's own polkit (decision 0297 point 4, roadmap M4.125): the
//! daemon `atomos-authority`, which serves `org.freedesktop.PolicyKit1` on
//! the system bus of every image, started by the bus for its name's first
//! call under an account of its own, without capabilities.
//!
//! It answers what systemd's `run0` and the manager's other verbs, logind,
//! NetworkManager and every other mechanism of the image ask polkit, by
//! atomos's own model (`atomos_authority_model`): the image's actions
//! compiled at build into one table (`atomos_authority_model::table::LAID`),
//! the actions that grant root refused to everybody but root until the
//! certificate check at the screen stands (D-20261231-0133), the rules
//! decided elsewhere, and every check decided fail closed.
//!
//! - [`command_line`]: its command line's tree, by which `main` reads its
//!   one word, the image's table;
//! - [`resolve`]: the caller and the subject resolved through the kernel
//!   and logind, never by a number a caller says;
//! - [`interface`]: the name, object and interface polkit's description
//!   gives, and where an image lays its table;
//! - [`service`]: the methods answered, and every check recorded.
//!
//! There are no agents, no rule engine and no set-user-ID helper; no
//! question is asked until the protected dialog is wired (roadmap M22.229):
//! a check that would ask a person is refused at once, saying so.
//!
//! A library for what else links it: the program's own `main`, the tests
//! in `tests/`, and the module that lays it on every image.

#![forbid(unsafe_code)]

pub mod command_line;
pub mod interface;
pub mod resolve;
pub mod service;

/// The shared objects the program is linked against, beside the loader:
/// Debian's, by the names decision 0039 gives them.
pub const LINKED: [&str; 2] = ["libc.so.6", "libgcc_s.so.1"];
