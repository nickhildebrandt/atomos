// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/lib.rs`; the message catalogues cut, the
//! program's start and the Shell's own version added, and the crate documented.
//!
//! aosh, the atomos Shell: fish 4.10.0 adopted as a program of its own,
//! GPL-2.0-only, linking no crate of atomos (D-20261223-0301,
//! D-20261223-0532; roadmap M24.47). The library is the whole Shell -- the
//! language, its parser and executor, the line editor, the builtins, the
//! environment and the history -- and the program `aosh` is one call of
//! [`program::main`], which reads the options, the configuration in the
//! Shell's own places (`/etc/aosh`, `/usr/share/aosh`, `~/.config/aosh`;
//! the coordinator's ruling 7 of 2026-12-29) and runs what it is given.
//!
//! What the Shell says of itself: the release of fish whose language it
//! speaks (`$FISH_VERSION`, which scripts compare) and its own version
//! line, which `aosh --version` prints.
//!
//! ```
//! assert_eq!(atomos_aosh::BUILD_VERSION, "4.10.0");
//! assert!(atomos_aosh::AOSH_VERSION.starts_with(env!("CARGO_PKG_VERSION")));
//! ```

/// The release of fish the Shell follows, the language's version that
/// `$FISH_VERSION` states and scripts compare.
pub const BUILD_VERSION: &str = env!("FISH_BUILD_VERSION");

/// The atomos Shell's own version: the workspace's, and the commit atomos
/// states for every program (decision 0068).
pub const AOSH_VERSION: &str = env!("AOSH_VERSION");

#[macro_use]
pub mod common;

#[macro_use]
pub mod wutil;

pub mod abbrs;
pub mod ast;
pub mod autoload;
pub mod builtins;
pub mod complete;
pub mod editable_line;
pub mod env;
pub mod env_dispatch;
pub mod env_universal_common;
pub mod event;
pub mod exec;
pub mod expand;
pub mod fd_monitor;
pub mod fd_readable_set;
pub mod fds;
pub mod flog;
pub mod fork_exec;
pub mod fs;
pub mod function;
pub mod global_safety;
pub mod highlight;
pub mod history;
pub mod input;
pub mod io;
pub mod job_group;
pub mod key;
pub mod kill;
mod local_time;
pub mod locale;
pub mod nix;
pub mod null_terminated_array;
pub mod operation_context;
pub mod pager;
pub(crate) mod panic;
pub mod parse_constants;
pub mod parse_execution;
pub mod parse_tree;
pub mod parse_util;
pub mod parser;
pub mod parser_keywords;
pub mod path;
pub(crate) mod prelude;
pub mod proc;
pub mod program;
pub mod re;
pub mod reader;
pub mod redirection;
pub mod screen;
pub mod signal;
mod stdx;
pub mod terminal;
pub mod termsize;
pub mod text_face;
pub mod threads;
pub mod timeout;
pub mod timer;
pub mod tinyexpr;
pub mod tokenizer;
pub mod topic_monitor;
pub mod trace;
pub mod tty_handoff;
pub mod universal_notifier;
pub mod wait_handle;
pub mod wildcard;

/// What it names may go to another thread and be shared between threads: a
/// constant of `Shared<T>` compiles only where `T` is `Send` and `Sync`, and
/// holds no code (CONTRIBUTING §7a, a type a thread pool shares).
struct Shared<T: Send + Sync>(core::marker::PhantomData<T>);

/// The history a session's threads share (its saves run on a background
/// thread): a change that stops the sharing fails this crate's build.
const _: Shared<history::History> = Shared(core::marker::PhantomData);

#[cfg(test)]
mod tests;
