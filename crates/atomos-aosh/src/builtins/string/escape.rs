// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/string/escape.rs`; its names by atomos's
//! rules, its `unwrap` cut, its items documented and its tests by what they
//! show.
//!
//! `string escape`: each input escaped in one of the language's styles,
//! for a script, a variable's name, a URL or a regular expression.

use atomos_aosh_common::{EscapeFlags, EscapeStringStyle, escape_string};

use super::{OptionRefused, StringSubCommand, arguments};
use crate::builtins::prelude::*;
use crate::error_format;

/// `string escape`'s switches.
#[derive(Default)]
pub(super) struct Escape {
    /// `--no-quoted`: the script style without its quotes.
    no_quoted: bool,
    /// `--style`: the style escaped in.
    style: EscapeStringStyle,
}

impl StringSubCommand<'_> for Escape {
    const LONG_OPTIONS: &'static [WOption<'static>] = &[
        wopt(L!("no-quoted"), NoArgument, 'n'),
        wopt(L!("style"), RequiredArgument, NON_OPTION_CHAR),
    ];
    const SHORT_OPTIONS: &'static wstr = L!("n");

    fn parse_opt(
        &mut self,
        option: char,
        argument: Option<&wstr>,
    ) -> Result<(), OptionRefused<'_>> {
        match (option, argument) {
            ('n', _) => self.no_quoted = true,
            (NON_OPTION_CHAR, Some(argument)) => {
                self.style = argument
                    .try_into()
                    .map_err(|_why| error_format!("Invalid escape style '%s'", argument))?;
            }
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
        // Currently, only the script style supports options.
        // Ignore them for other styles for now.
        let style = match self.style {
            EscapeStringStyle::Script(..) if self.no_quoted => {
                EscapeStringStyle::Script(EscapeFlags {
                    no_quoted: true,
                    ..Default::default()
                })
            }
            style => style,
        };

        let mut escaped_any = false;
        for InputValue { arg, want_newline } in arguments(args, optind, streams) {
            let mut escaped = escape_string(&arg, style);

            if want_newline {
                escaped.push('\n');
            }

            streams.out.append(&escaped);
            escaped_any = true;
        }

        if escaped_any {
            Ok(())
        } else {
            Err(STATUS_CMD_ERROR)
        }
    }
}

#[cfg(test)]
mod tests {
    use rand::RngExt as _;

    use crate::builtins::prelude::*;
    use crate::builtins::shared::tests::script;
    use crate::builtins::string::tests::{each_holds, string_with};
    use crate::tests::prelude::property;

    /// Verifies: REQ-SHELL-143. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-escape.rst`: the script style quotes where
    /// that is simpler and escapes otherwise, `-n` never quotes; nothing
    /// escaped is status 1.
    #[test]
    fn escape_s_script_style_quotes_or_escapes_each_input() {
        each_holds(&[
            (&["escape"], STATUS_CMD_ERROR, ""),
            (&["escape", ""], STATUS_CMD_OK, "''\n"),
            (&["escape", "-n", ""], STATUS_CMD_OK, "\n"),
            (&["escape", "a"], STATUS_CMD_OK, "a\n"),
            (&["escape", "\x07"], STATUS_CMD_OK, "\\cg\n"),
            (&["escape", "\"x\""], STATUS_CMD_OK, "'\"x\"'\n"),
            (&["escape", "hello world"], STATUS_CMD_OK, "'hello world'\n"),
            (
                &["escape", "-n", "hello world"],
                STATUS_CMD_OK,
                "hello\\ world\n",
            ),
            (
                &["escape", "hello", "world"],
                STATUS_CMD_OK,
                "hello\nworld\n",
            ),
            (&["escape", "-n", "~"], STATUS_CMD_OK, "\\~\n"),
            (
                &["escape", "--style=script", "-n", "a b"],
                STATUS_CMD_OK,
                "a\\ b\n",
            ),
        ]);
    }

    /// Verifies: REQ-SHELL-143. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-escape.rst` and `tests/checks/string.fish`:
    /// the var, url and regex styles, `-n` taking no effect on them, and an
    /// unknown style refused with status 2.
    #[test]
    fn escape_s_other_styles_encode_as_documented() {
        each_holds(&[
            (
                &["escape", "--style=var", "a1 b2\u{6161}"],
                STATUS_CMD_OK,
                "a1_20_b2_E6_85_A1_\n",
            ),
            (
                &["escape", "--style=var", "-n", "a\u{f6}b"],
                STATUS_CMD_OK,
                "a_C3_B6_b\n",
            ),
            (
                &["escape", "--style=url", "a\u{f6}b"],
                STATUS_CMD_OK,
                "a%C3%B6b\n",
            ),
            (
                &["escape", "--style=url", "\u{4e2d}"],
                STATUS_CMD_OK,
                "%E4%B8%AD\n",
            ),
            (
                &["escape", "--style=regex", ".ext"],
                STATUS_CMD_OK,
                "\\.ext\n",
            ),
            (
                &["escape", "--style=regex", "^this is a literal string"],
                STATUS_CMD_OK,
                "\\^this is a literal string\n",
            ),
            (
                &["escape", "--style=regex", "hello\nworld"],
                STATUS_CMD_OK,
                "hello\\nworld\n",
            ),
            (
                &["escape", "--style=unknown-style"],
                STATUS_INVALID_ARGS,
                "",
            ),
        ]);
        assert_eq!(
            string_with(&["escape", "--style=unknown-style"]).error,
            "string escape: Invalid escape style 'unknown-style'\n"
        );
    }

    /// Verifies: REQ-SHELL-143. Technique: partition. Oracle: specification.
    /// fish's `doc_src/cmds/string-escape.rst`: `echo \x07 | string escape`
    /// writes `\cg`.
    #[test]
    fn escape_reads_standard_input_line_by_line() {
        let answer = script("printf '\\a\\nb' | string escape", None);
        assert_eq!(
            (answer.status, answer.output.as_str()),
            (STATUS_CMD_OK, "\\cg\nb")
        );
    }

    /// Verifies: REQ-SHELL-143. Technique: property. Oracle: relation.
    /// fish's `doc_src/cmds/string-escape.rst`: "string unescape performs the
    /// inverse of the string escape command" -- for the script, var and url
    /// styles, any text escaped and unescaped again is the text.
    #[test]
    fn unescape_inverts_escape_in_every_style_it_reads() {
        const ALPHABET: &[char] = &[
            'a',
            'Z',
            '0',
            ' ',
            '\t',
            '\n',
            '\'',
            '"',
            '\\',
            '$',
            '*',
            '?',
            '~',
            '#',
            '%',
            '_',
            '-',
            '(',
            ')',
            '{',
            '}',
            '[',
            ']',
            ';',
            '&',
            '|',
            '<',
            '>',
            '^',
            '\u{f6}',
            '\u{4e2d}',
            '\u{1f41f}',
            '\x07',
            '\x1b',
        ];
        property(
            "unescape_inverts_escape_in_every_style_it_reads",
            |random| {
                let style = ["script", "var", "url"][random.random_range(0..3)];
                let length = random.random_range(0..12);
                let text: String = (0..length)
                    .map(|_| ALPHABET[random.random_range(0..ALPHABET.len())])
                    .collect();
                (style, text)
            },
            |(style, text)| {
                let style_option = format!("--style={style}");
                let escaped = string_with(&["escape", &style_option, "--", text]);
                let escaped = escaped
                    .output
                    .strip_suffix('\n')
                    .unwrap_or(&escaped.output)
                    .to_owned();
                let unescaped = string_with(&["unescape", &style_option, "--", &escaped]);
                let why = format!("escaped as {escaped:?}, unescaped as {unescaped:?}");
                (unescaped.status == STATUS_CMD_OK && unescaped.output == format!("{text}\n"))
                    .then_some(())
                    .ok_or(why)
            },
        );
    }
}
