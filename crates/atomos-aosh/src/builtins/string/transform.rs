// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/string/transform.rs`; its names by
//! atomos's rules, its items documented and tests added.
//!
//! `string lower` and `string upper`: each input in lower or upper case.

use super::{OptionRefused, StringSubCommand, arguments};
use crate::builtins::prelude::*;

/// `string lower`'s or `string upper`'s switch and its case mapping.
pub(super) struct Transform {
    /// `--quiet`: nothing written, the status alone.
    pub(super) quiet: bool,
    /// The mapping each input is written through.
    pub(super) func: fn(&wstr) -> WString,
}

impl StringSubCommand<'_> for Transform {
    const LONG_OPTIONS: &'static [WOption<'static>] = &[wopt(L!("quiet"), NoArgument, 'q')];
    const SHORT_OPTIONS: &'static wstr = L!("q");
    fn parse_opt(
        &mut self,
        option: char,
        _argument: Option<&wstr>,
    ) -> Result<(), OptionRefused<'_>> {
        match option {
            'q' => self.quiet = true,
            _ => return Err(OptionRefused::UnknownOption),
        }
        Ok(())
    }

    fn handle(
        &mut self,
        _parser: &mut Parser,
        streams: &mut IoStreams,
        optind: &mut usize,
        args: &[&wstr],
    ) -> Result<(), ErrorCode> {
        let mut transformed_count = 0usize;

        for InputValue { arg, want_newline } in arguments(args, optind, streams) {
            let transformed = (self.func)(&arg);
            if transformed != arg {
                transformed_count += 1;
            }
            if !self.quiet {
                streams.out.append(&transformed);
                if want_newline {
                    streams.out.append('\n');
                }
            } else if transformed_count > 0 {
                return Ok(());
            }
        }

        if transformed_count > 0 {
            Ok(())
        } else {
            Err(STATUS_CMD_ERROR)
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::builtins::prelude::*;
    use crate::builtins::shared::tests::script;
    use crate::builtins::string::tests::each_holds;

    /// Verifies: REQ-SHELL-146. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-lower.rst` and string-upper.rst: each
    /// input in lower or upper case; status 0 where one was changed.
    #[test]
    fn lower_and_upper_change_each_input_s_case() {
        each_holds(&[
            (&["lower"], STATUS_CMD_ERROR, ""),
            (&["lower", "ABC", "def"], STATUS_CMD_OK, "abc\ndef\n"),
            (&["lower", "abc"], STATUS_CMD_ERROR, "abc\n"),
            (&["upper", "abc", "\u{e4}"], STATUS_CMD_OK, "ABC\n\u{c4}\n"),
            (&["upper", "ABC"], STATUS_CMD_ERROR, "ABC\n"),
            (&["upper", "-q", "ABC", "x", "y"], STATUS_CMD_OK, ""),
            (&["lower", "--quiet", "abc"], STATUS_CMD_ERROR, ""),
        ]);
    }

    /// Verifies: REQ-SHELL-146. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string.rst`: a last line of standard input without
    /// its newline is written without one.
    #[test]
    fn upper_keeps_a_missing_final_newline_of_standard_input() {
        let answer = script("printf 'a\\nb' | string upper", None);
        assert_eq!(
            (answer.status, answer.output.as_str()),
            (STATUS_CMD_OK, "A\nB")
        );
    }
}
