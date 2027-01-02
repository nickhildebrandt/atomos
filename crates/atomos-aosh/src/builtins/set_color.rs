// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/set_color.rs`; its colour listing a type
//! of its own, its assertion and translation cut, its names by atomos's rules
//! and tests added.
//!
//! The `set_color` builtin: writes the terminal's sequences for a colour
//! and a style of text, or lists the named colours
//! (`doc_src/cmds/set_color.rst`). Its options are read by `text_face`,
//! which the Shell's colour variables share.

use atomos_aosh_colour::{Colour, NAMED_COLOURS};
use atomos_aosh_widestring::bytes2wcstring;

use super::prelude::*;
use crate::{
    builtins::Error,
    error_format,
    terminal::Outputter,
    text_face::{
        self, ParsedArgs, PrintColoursArgs, TextFace, TextStyling, parse_text_face_and_options,
    },
};

/// The colours to list and how: in their own colour and style where the
/// output is a terminal (`styled`), by name alone where it is not.
struct ColourList<'names> {
    names: &'names [&'names wstr],
    styled: bool,
    style: TextStyling,
    background: Option<Colour>,
    underline_colour: Option<Colour>,
}

impl ColourList<'_> {
    /// Writes `name`, in its own colour where the list is styled.
    fn write_name(&self, out: &mut Outputter, name: &wstr) {
        if self.styled {
            out.set_text_face(TextFace::new(
                Colour::from_wstr(name).unwrap_or(Colour::None),
                self.background.unwrap_or(Colour::None),
                self.underline_colour.unwrap_or(Colour::None),
                self.style,
            ));
        }
        out.write_wstr(name);
        if self.styled {
            out.reset_text_face();
        }
    }

    /// The list: the names given, one a line, or, where none is given, the
    /// sixteen named colours, each line a colour and its aliases (`red`,
    /// `yellow or brown`), and `normal` last.
    fn written(&self) -> Vec<u8> {
        let mut out = Outputter::new_buffering();
        if self.names.is_empty() {
            for main in NAMED_COLOURS.iter().filter(|named| !named.alias) {
                let mut line = Outputter::new_buffering();
                self.write_name(&mut line, main.name);
                let mut text = bytes2wcstring(line.contents());
                for alias in NAMED_COLOURS
                    .iter()
                    .filter(|named| named.alias && named.index == main.index)
                {
                    let mut written = Outputter::new_buffering();
                    self.write_name(&mut written, alias.name);
                    text = sprintf!("%s or %s", text, bytes2wcstring(written.contents()));
                }
                out.write_wstr(&text);
                out.writech('\n');
            }
            self.write_name(&mut out, L!("normal"));
            out.writech('\n');
        } else {
            for name in self.names {
                self.write_name(&mut out, name);
                out.writech('\n');
            }
        }
        out.contents().to_vec()
    }
}

/// Runs `set_color`: writes the sequences that set the colours and styles
/// its arguments name, or, with `--print-colors`, lists colours.
///
/// # Errors
///
/// 1 without arguments, quietly (scripts pass it colour variables that may
/// be unset); 2 for an unknown colour, option or style, a missing or
/// unexpected argument of an option, `--foreground` beside a colour
/// argument or beside `--print-colors`.
pub fn set_color(
    parser: &mut Parser,
    streams: &mut IoStreams,
    argv: &mut [&wstr],
) -> BuiltinResult {
    if argv.len() <= 1 {
        return Err(STATUS_CMD_ERROR);
    }

    let specified_face = match parse_text_face_and_options(argv, /*is_builtin=*/ true) {
        Ok(ParsedArgs::SetFace(face)) => face,
        Ok(ParsedArgs::PrintColours(PrintColoursArgs {
            fg_args,
            bg,
            underline_colour,
            style,
        })) => {
            let list = ColourList {
                names: fg_args,
                styled: streams.out_is_terminal(),
                style,
                background: bg,
                underline_colour,
            };
            streams.out.append(&bytes2wcstring(&list.written()));
            return Ok(SUCCESS);
        }
        Ok(ParsedArgs::PrintHelp) => {
            builtin_print_help(parser, streams, argv[0]);
            return Ok(SUCCESS);
        }
        Err(error) => {
            refuse(parser, streams, argv, &error);
            return Err(STATUS_INVALID_ARGS);
        }
    };

    let mut out = Outputter::new_buffering_no_assume_normal();

    // For historical reasons "set_color normal" resets all colours and
    // modes, and so does "set_color reset" (undocumented).
    out.set_text_face_no_magic(
        TextFace::new(
            specified_face.fg.unwrap_or(Colour::None),
            specified_face.bg.unwrap_or(Colour::None),
            specified_face.underline_colour.unwrap_or(Colour::None),
            specified_face.style,
        ),
        specified_face.reset,
    );

    // A terminal that shows no colour (a dumb or a monochrome one) is
    // written nothing for a foreground colour; something is written all
    // the same, else `echo (set_color foo)bar` would make "bar" disappear
    // in the cartesian product.
    if specified_face.fg.is_some() && out.contents().is_empty() {
        out.reset_text_face();
    }

    streams.out.append(&bytes2wcstring(out.contents()));
    Ok(SUCCESS)
}

/// Says why the arguments were refused; a missing argument of
/// `--background` or `--underline-color` quietly, as a missing colour of
/// `set_color` itself is.
fn refuse(parser: &Parser, streams: &mut IoStreams, argv: &[&wstr], error: &text_face::Error<'_>) {
    let message = match *error {
        text_face::Error::MissingOptArg => return,
        text_face::Error::UnexpectedOptArg(option_index) => {
            error_format!(Error::UNEXP_OPT_ARG, argv[option_index]).full_trailer(parser)
        }
        text_face::Error::InvalidOptArg(name, value) => {
            error_format!("%s: invalid option argument: %s", name, value)
        }
        text_face::Error::UnknownColour(arg) => error_format!("Unknown color '%s'", arg),
        text_face::Error::UnknownUnderlineStyle(arg) => {
            error_format!("invalid underline style: %s", arg)
        }
        text_face::Error::UnknownOption(unknown_option_index) => {
            error_format!(Error::UNKNOWN_OPT, argv[unknown_option_index]).full_trailer(parser)
        }
        text_face::Error::InvalidFgArgCombination => error_format!(
            "%s: option cannot be used with a non-option argument",
            "--foreground"
        ),
        text_face::Error::InvalidFgPrintColourCombination => {
            error_format!(Error::COMBO_EXCLUSIVE, "--foreground", "--print-colors")
        }
    };
    message.cmd(argv[0]).finish(streams);
}

#[cfg(test)]
mod tests {
    use super::ColourList;
    use crate::builtins::tests::ran;
    use crate::text_face::TextStyling;

    /// Each line of `script`'s output escaped as `string escape` escapes
    /// it, so that a sequence reads as fish's checks write it.
    fn escaped(script: &str) -> (String, String, i32) {
        let ran = ran(&format!("string escape -- ({script})"));
        (ran.output, ran.errors, ran.status)
    }

    mod faces {
        use super::escaped;

        /// Verifies: REQ-SHELL-32. Technique: partition. Oracle: specification.
        #[test]
        fn named_colours_write_their_select_graphic_rendition() {
            for (script, sequence) in [
                ("set_color normal", "\\e\\[m"),
                ("set_color reset", "\\e\\[m"),
                ("set_color --reset", "\\e\\[m"),
                ("set_color red yellow", "\\e\\[31m"),
                ("set_color -fred", "\\e\\[31m"),
                ("set_color --foreground red", "\\e\\[31m"),
                ("set_color --foreground normal", "\\e\\[39m"),
                ("set_color --background=green", "\\e\\[42m"),
                (
                    "set_color --bold red --background=blue",
                    "\\e\\[31\\;44\\;1m",
                ),
                (
                    "set_color --strikethrough red --background=normal",
                    "\\e\\[31\\;49\\;9m",
                ),
                ("set_color --italics", "\\e\\[3m"),
                ("set_color --italics=off", "\\e\\[23m"),
                ("set_color -r", "\\e\\[7m"),
                ("set_color -soff", "\\e\\[29m"),
                ("set_color --underline=curly", "\\e\\[4:3m"),
                ("set_color -u", "\\e\\[4m"),
                ("set_color --underline-color=red", "\\e\\[58:5:1m"),
                ("set_color --underline-color=normal", "\\e\\[59m"),
            ] {
                assert_eq!(
                    escaped(script),
                    (format!("{sequence}\n"), String::new(), 0),
                    "{script}"
                );
            }
        }

        /// Verifies: REQ-SHELL-381. Technique: partition. Oracle: specification.
        #[test]
        fn a_dumb_terminal_is_written_no_sequence() {
            use crate::builtins::tests::Shell;
            use crate::screen::{IS_DUMB, is_dumb};

            // The terminal's kind is the process's, set back as it was.
            let mut shell = Shell::new();
            let before = is_dumb();
            IS_DUMB.store(true);
            let ran = shell.ran("set_color red | string length; echo $pipestatus");
            IS_DUMB.store(before);
            assert_eq!((ran.output.as_str(), ran.errors.as_str()), ("0 1\n", ""));
        }
    }

    mod lists {
        use super::{ColourList, TextStyling};
        use crate::prelude::*;
        use crate::tests::prelude::serial;

        /// The documentation's sixteen named colours, each with its
        /// aliases, and `normal`.
        const DOCUMENTED: [&str; 17] = [
            "black",
            "red",
            "green",
            "yellow or brown",
            "blue",
            "magenta or purple",
            "cyan",
            "white or grey",
            "brblack or brgrey",
            "brred",
            "brgreen",
            "bryellow or brbrown",
            "brblue",
            "brmagenta or brpurple",
            "brcyan",
            "brwhite",
            "normal",
        ];

        /// Verifies: REQ-SHELL-33. Technique: partition. Oracle: specification.
        #[test]
        fn the_colour_listing_names_the_named_colours_with_their_aliases() {
            let ran = crate::builtins::tests::ran("set_color --print-colors");
            let mut lines: Vec<&str> = ran.output.lines().collect();
            assert_eq!(lines.pop(), Some("normal"));
            lines.sort_unstable();
            let mut documented = DOCUMENTED[..16].to_vec();
            documented.sort_unstable();
            assert_eq!(lines, documented);
            assert_eq!(ran.status, 0);
        }

        /// Verifies: REQ-SHELL-33. Technique: partition. Oracle: specification.
        #[test]
        fn the_colour_listing_names_the_colours_given_by_name_alone_off_a_terminal() {
            let ran = crate::builtins::tests::ran("set_color -c red f00 g3");
            assert_eq!(
                (ran.output.as_str(), ran.errors.as_str(), ran.status),
                ("red\nf00\ng3\n", "", 0)
            );
        }

        /// Verifies: REQ-SHELL-382. Technique: partition. Oracle: specification.
        #[test]
        fn on_a_terminal_each_colour_is_written_in_itself_then_reset() {
            // Whether the terminal is dumb is the whole process's, which a
            // test of `TERM` changes under the lock.
            let _serial = serial();
            let names = [L!("red"), L!("g3")];
            let list = ColourList {
                names: &names,
                styled: true,
                style: TextStyling::terminal_default(),
                background: None,
                underline_colour: None,
            };
            assert_eq!(
                String::from_utf8(list.written()).expect("UTF-8"),
                "\x1b[31mred\x1b[m\ng3\x1b[m\n"
            );
            let all = ColourList { names: &[], ..list };
            let written = String::from_utf8(all.written()).expect("UTF-8");
            assert!(written.starts_with("\x1b[30mblack\x1b[m\n"), "{written:?}");
            assert!(
                written.contains("\x1b[33myellow\x1b[m or \x1b[33mbrown\x1b[m\n"),
                "{written:?}"
            );
            assert!(written.ends_with("normal\x1b[m\n"), "{written:?}");
        }
    }

    mod refusals {
        use crate::builtins::tests::ran;

        /// Verifies: REQ-SHELL-34. Technique: partition. Oracle: specification.
        #[test]
        fn refused_arguments_fail_with_status_two_and_say_why() {
            for (script, message) in [
                (
                    "set_color --foreground reset",
                    "set_color: Unknown color 'reset'\n",
                ),
                (
                    "set_color --background=reset",
                    "set_color: Unknown color 'reset'\n",
                ),
                (
                    "set_color --foreground red red",
                    "set_color: --foreground: option cannot be used with a non-option argument\n",
                ),
                (
                    "set_color --foreground red --print-colors",
                    "set_color: --foreground --print-colors: options cannot be used together\n",
                ),
                (
                    "set_color --italics=foo",
                    "set_color: --italics: invalid option argument: foo\n",
                ),
                (
                    "set_color --underline=asdf",
                    "set_color: invalid underline style: asdf\n",
                ),
            ] {
                let ran = ran(&format!("{script}; echo $status"));
                assert_eq!(
                    (ran.output.as_str(), ran.errors.as_str()),
                    ("2\n", message),
                    "{script}"
                );
            }
        }

        /// Verifies: REQ-SHELL-34. Technique: partition. Oracle: specification.
        #[test]
        fn unknown_options_and_unexpected_arguments_name_the_option() {
            for (script, first_line) in [
                (
                    "set_color --unknown-opt",
                    "set_color: --unknown-opt: unknown option",
                ),
                (
                    "set_color --bold=red",
                    "set_color: --bold=red: option does not take an argument",
                ),
            ] {
                let ran = ran(&format!("{script}; echo $status"));
                assert_eq!(ran.output, "2\n", "{script}");
                assert_eq!(ran.errors.lines().next(), Some(first_line), "{script}");
                assert!(
                    ran.errors
                        .contains("(Type 'set_color --help' for related documentation)"),
                    "{script}: {}",
                    ran.errors
                );
            }
        }

        /// Verifies: REQ-SHELL-380. Technique: boundary. Oracle: specification.
        #[test]
        fn without_arguments_it_fails_quietly_with_status_one() {
            let ran = ran("set_color; echo $status");
            assert_eq!((ran.output.as_str(), ran.errors.as_str()), ("1\n", ""));
        }

        /// Verifies: REQ-SHELL-34. Technique: boundary. Oracle: specification.
        #[test]
        fn a_missing_colour_of_an_option_fails_quietly_with_status_two() {
            let ran = ran(
                "set_color --background; echo $status; set_color red --underline-color; echo $status",
            );
            assert_eq!((ran.output.as_str(), ran.errors.as_str()), ("2\n2\n", ""));
        }

        /// Verifies: REQ-SHELL-365, REQ-SHELL-476. Technique: partition. Oracle: specification.
        /// `--help` prints the builtin's page, compiled in from `doc_src`.
        #[test]
        fn help_is_asked_and_succeeds() {
            let ran = ran("set_color --help; echo $status");
            assert_eq!(
                ran.output,
                format!("{}0\n", crate::builtins::page("set_color").text)
            );
        }
    }
}
