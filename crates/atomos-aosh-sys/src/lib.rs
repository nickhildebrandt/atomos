// SPDX-License-Identifier: GPL-2.0-only

//! The atomos Shell's calls of the system and of PCRE2 that no safe call of
//! std or nix makes: the one crate of the Shell that may hold `unsafe`
//! (D-20261223-0659; CONTRIBUTING §3 and §15.1, exception AS). Its module
//! `raw` is the one place it may be written, the lint lifted there once;
//! each use stands under a `// SAFETY:` comment naming the precondition it
//! relies on, a test holds that precondition, and the Shell's tests on a
//! build VM run the call. What comes here, and what stays, the coordinator
//! decides file by file after the Shell's blocks U1 to U4 (the
//! coordinator's ruling 6 of 2026-12-29, D-20261227-1526-33); the Shell's
//! crates link it as their blocks move their calls in.
//!
//! The crate is GPL-2.0-only, the Shell's licence, and links nothing of
//! atomos, nor does any crate of atomos link it (D-20261223-0532).
//!
//! Each block's calls are a module of their own, which says what holds
//! them; the line editor's are [`reader`]:
//!
//! ```
//! use atomos_aosh_sys::reader;
//!
//! let (pipe, _writer) = std::io::pipe()?;
//! let refused = reader::terminal_attributes(std::os::fd::AsRawFd::as_raw_fd(&pipe));
//! assert_eq!(refused.map_err(|error| error.raw_os_error()).err(), Some(Some(libc::ENOTTY)));
//! # Ok::<(), std::io::Error>(())
//! ```
//!
//! [`accounts`] walks the system's account database, which completing
//! `~name` asks for every account's name:
//!
//! ```
//! use std::ops::ControlFlow;
//!
//! let mut names = Vec::new();
//! atomos_aosh_sys::accounts::for_each_name(|name| {
//!     names.push(name.to_owned());
//!     ControlFlow::Continue(())
//! });
//! assert!(names.iter().any(|name| name == "root"));
//! ```

#![deny(unsafe_code)]

pub mod accounts;
mod raw;
pub mod reader;
