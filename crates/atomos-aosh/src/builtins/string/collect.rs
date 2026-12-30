// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/string/collect.rs`; its names by
//! atomos's rules, its items documented and tests added.
//!
//! `string collect`: its inputs written as one value, trailing newlines
//! trimmed unless asked to keep them.

use super::{OptionRefused, StringSubCommand, arguments};
use crate::builtins::prelude::*;

/// `string collect`'s switches.
#[derive(Default)]
pub(super) struct Collect {
    /// `--allow-empty`: an empty value where nothing was collected.
    allow_empty: bool,
    /// `--no-trim-newlines`: trailing newlines kept.
    no_trim_newlines: bool,
}

impl StringSubCommand<'_> for Collect {
    const LONG_OPTIONS: &'static [WOption<'static>] = &[
        wopt(L!("allow-empty"), NoArgument, 'a'),
        wopt(L!("no-trim-newlines"), NoArgument, 'N'),
    ];
    const SHORT_OPTIONS: &'static wstr = L!("Na");

    fn parse_opt(
        &mut self,
        option: char,
        _argument: Option<&wstr>,
    ) -> Result<(), OptionRefused<'_>> {
        match option {
            'a' => self.allow_empty = true,
            'N' => self.no_trim_newlines = true,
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
        let mut appended = 0usize;

        for InputValue { arg, want_newline } in
            arguments(args, optind, streams).with_split_behaviour(SplitBehaviour::Never)
        {
            let arg = if self.no_trim_newlines {
                &arg
            } else {
                let trim_len = arg.len() - arg.chars().rev().take_while(|&c| c == '\n').count();
                &arg[..trim_len]
            };

            streams
                .out
                .append_with_separation(arg, SeparationType::Explicitly, want_newline);
            appended += arg.len();
        }

        // If we haven't printed anything and "no_empty" is set,
        // print something empty. Helps with empty elision:
        // echo (true | string collect --allow-empty)"bar"
        // prints "bar".
        if self.allow_empty && appended == 0 {
            streams.out.append_with_separation(
                L!(""),
                SeparationType::Explicitly,
                true, /* historical behaviour is to always print a newline */
            );
        }

        if appended > 0 {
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

    /// Verifies: REQ-SHELL-142. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-collect.rst`: the inputs are written as
    /// one, trailing newlines trimmed unless `--no-trim-newlines`; nothing
    /// collected is status 1, and with `--allow-empty` an empty value.
    #[test]
    fn collect_writes_its_inputs_as_one_value() {
        each_holds(&[
            (&["collect"], STATUS_CMD_ERROR, ""),
            (&["collect", "a", "b"], STATUS_CMD_OK, "a\nb\n"),
            (&["collect", "a\n\n"], STATUS_CMD_OK, "a\n"),
            (&["collect", "-N", "a\n\n"], STATUS_CMD_OK, "a\n\n\n"),
            (&["collect", "\n"], STATUS_CMD_ERROR, "\n"),
            (&["collect", "-a"], STATUS_CMD_ERROR, "\n"),
            (&["collect", "--allow-empty", ""], STATUS_CMD_ERROR, "\n\n"),
        ]);
    }

    /// Verifies: REQ-SHELL-142. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-collect.rst`: from standard input the whole
    /// input is one value, its trailing newlines trimmed, and no newline
    /// is added after it.
    #[test]
    fn collect_reads_standard_input_as_one_value() {
        let answer = script("printf 'a\\nb\\n\\n' | string collect", None);
        assert_eq!(
            (answer.status, answer.output.as_str()),
            (STATUS_CMD_OK, "a\nb")
        );
        let kept = script("printf 'a\\n' | string collect -N", None);
        assert_eq!((kept.status, kept.output.as_str()), (STATUS_CMD_OK, "a\n"));
    }
}
