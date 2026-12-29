// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! `jq`, the command-line processor of JSON, adopted from jaq (roadmap
//! M24.46; the owner's decision D-20261223-0305: jaq taken in as jq).
//!
//! The library is the command's whole run, which its tests and its fuzz
//! targets link: [`run`] reads a command line and runs it in a
//! [`Context`] -- standard input, output and error, whether output is a
//! terminal, the environment -- with no state of the process's. Inside it:
//!
//! - the language (from jaq-core): its lexer, parser, compiler and
//!   interpreter, generic over the values it runs on;
//! - the standard library (from jaq-std): the filters written natively and
//!   those defined in the language itself;
//! - the values (from jaq-json): JSON's six kinds, shared by reference,
//!   read and written by atomos-json, atomos's one reader and writer of
//!   JSON, never by a reader of their own;
//! - the command (from jaq): the command line, read by atomos-arguments,
//!   the input read as a stream of JSON texts or lines, each output written
//!   in jq's styles.
//!
//! What jq does and this does not yet, and where it does otherwise, is
//! listed in `ATTRIBUTION.md` and the roadmap's row M24.46.
//!
//! ```
//! use std::ffi::OsString;
//!
//! let words: Vec<OsString> = ["-c", ".a + 1"].into_iter().map(OsString::from).collect();
//! let mut output = Vec::new();
//! let mut error = Vec::new();
//! let status = atomos_jq::run(
//!     &words,
//!     &mut atomos_jq::Context {
//!         input: &mut &b"{\"a\": 1} {\"a\": 41}"[..],
//!         output: &mut output,
//!         error: &mut error,
//!         terminal: false,
//!         environment: &[],
//!     },
//! );
//! assert_eq!((status, output.as_slice(), error.as_slice()), (0, &b"2\n42\n"[..], &b""[..]));
//! ```

#![forbid(unsafe_code)]

mod command;
mod language;
mod library;
mod value;

pub use command::{Context, compiles, on_a_thread, run};

/// The stack a run of `jq` takes: a filter nested 256 levels, twice the
/// reader's bound, is read, compiled and run within 8 MiB in a build
/// without optimisation and 2 MiB in a release (measured 2026-12-29, block
/// jaqadopt, every shape of nesting), and this is four times the larger. The program runs on a thread of it; the pages are touched
/// only as deep as a filter goes.
pub const STACK: usize = 32 << 20;
