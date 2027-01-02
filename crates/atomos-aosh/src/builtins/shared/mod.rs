// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/shared/mod.rs`; the help compiled
//! in and the helpers the builtins' tests share added.
//!
//! What every builtin shares: the error a builtin reports and how it is
//! said ([`error`]), the table of builtins, their statuses, the reading of
//! their arguments and their common options ([`misc`]), and the page each
//! prints for `--help` ([`help`], from the generated [`pages`]). A module
//! of its own, since every builtin's file names it.

mod error;
mod help;
mod misc;
mod pages;

pub use error::*;
pub(crate) use help::asks_for_page;
pub use help::{Page, page};
pub use misc::*;

#[cfg(test)]
pub(crate) mod tests {
    //! The helpers the builtins' tests share: a builtin run with its
    //! arguments, and a script run through the parser with its output
    //! taken.

    use std::ffi::c_int;

    use super::{BuiltinCmd, BuiltinResultExt as _};
    use crate::io::{IoChain, IoStreams, OutputStream, StringOutputStream};
    use crate::prelude::*;
    use crate::tests::prelude::*;

    /// What a builtin or a script said, and the status it ended with.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct Answer {
        /// What it wrote to its standard output.
        pub(crate) output: String,
        /// What it wrote to its standard error.
        pub(crate) error: String,
        /// Its status, `$status` after it.
        pub(crate) status: c_int,
    }

    /// `builtin` run with `arguments` -- its own name first, as a script
    /// would give it -- in a parser of its own, reading its arguments and
    /// never its standard input, with what it writes to each stream taken.
    pub(crate) fn run(builtin: BuiltinCmd, arguments: &[&str]) -> Answer {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        let mut output = OutputStream::String(StringOutputStream::new());
        let mut error = OutputStream::String(StringOutputStream::new());
        let chain = IoChain::new();
        let mut streams = IoStreams::new(&mut output, &mut error, &chain);
        streams.stdin_is_directly_redirected = false;
        let words: Vec<WString> = arguments.iter().copied().map(WString::from_str).collect();
        let mut argv: Vec<&wstr> = words.iter().map(WString::as_utfstr).collect();
        let status = builtin(parser, &mut streams, &mut argv).builtin_status_code();
        Answer {
            output: output.contents().to_string(),
            error: error.contents().to_string(),
            status,
        }
    }

    /// `script` run by a parser of its own, its standard output and error
    /// written to files of a directory of its own -- as a person's
    /// redirection writes them -- and read back, with `$status` after it.
    /// `input`, where given, is written to a file there whose path the
    /// script finds in `$input`: a builtin reads it as its standard input
    /// where the script redirects it, `string upper < $input`, since only a
    /// builtin's own redirection or pipe is its input.
    pub(crate) fn script(script: &str, input: Option<&str>) -> Answer {
        let _serial = serial();
        test_init();
        let directory = crate::tests::prelude::scratch_directory();
        let place = |name: &str| directory.path().join(name);
        let read =
            |name: &str| std::fs::read_to_string(place(name)).expect("the script's output is read");
        std::fs::write(place("input"), input.unwrap_or_default()).expect("its input is written");
        let whole = format!(
            "begin\nset -l input '{}'\n{script}\nend > '{}' 2> '{}'",
            place("input").display(),
            place("output").display(),
            place("error").display()
        );
        let parser = &mut TestParser::new();
        let result = parser.eval(&WString::from_str(&whole), &IoChain::new());
        Answer {
            output: read("output"),
            error: read("error"),
            status: result.status.status_value(),
        }
    }
}
