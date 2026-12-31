// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/reader/reader.rs`; split from the reader by
//! concern, its items documented and its tests added.
//!
//! The prompts and the terminal's title: running `fish_prompt`,
//! `fish_right_prompt`, `fish_mode_prompt` and `fish_title`.

use std::borrow::Cow;

use atomos_aosh_common::{EscapeFlags, EscapeStringStyle, escape_string};
use atomos_aosh_wcstringutil::join_strings;

use super::{
    DEFAULT_PROMPT, DEFAULT_TITLE, LEFT_PROMPT_FUNCTION_NAME, MODE_PROMPT_FUNCTION_NAME,
    RIGHT_PROMPT_FUNCTION_NAME, Reader, rendering::reader_save_screen_state,
};
use crate::{
    exec::exec_subshell,
    function,
    parser::Parser,
    prelude::*,
    proc::job_reap,
    terminal::{
        BufferedOutputter, Outputter,
        TerminalCommand::{self, Osc0WindowTitle, Osc1TabTitle},
    },
    tty_handoff::TtyHandoff,
};

/// Writes the title to the title bar, and the tab title where `fish_tab_title` is defined. This
/// function is called just before a new application starts executing and just after it finishes.
///
/// `cmd` is the command line passed to the title functions that are defined; `parser` is the
/// parser used to autoload and run them. If `reset_cursor_position` is set and a title was
/// written, a carriage return (`\r`) follows so that the line driver knows where we are.
pub fn reader_write_title(
    cmd: &wstr,
    parser: &mut Parser,
    reset_cursor_position: bool, /* = true */
) {
    fn write_title(
        parser: &mut Parser,
        out: &mut BufferedOutputter,
        cmd: &wstr,
        osc: fn(&[WString]) -> TerminalCommand<'_>,
        function_name: &wstr,
        fallback_title: Option<&wstr>,
    ) -> bool {
        let mut title_function_call;
        let mut title_command = fallback_title;
        if function::exists(function_name, parser) {
            title_function_call = function_name.to_owned();
            if !cmd.is_empty() {
                title_function_call.push(' ');
                title_function_call.push_utfstr(&escape_string(
                    cmd,
                    EscapeStringStyle::Script(EscapeFlags {
                        no_quoted: true,
                        no_tilde: true,
                        ..Default::default()
                    }),
                ));
            }
            title_command = Some(&title_function_call);
        }
        let Some(title_command) = title_command else {
            return false;
        };
        let mut title_buffer = vec![];
        _ = exec_subshell(
            title_command,
            parser,
            Some(&mut title_buffer),
            /*apply_exit_status=*/ false,
        );

        if !title_buffer.is_empty() {
            out.write_command(osc(&title_buffer));
            return true;
        }
        false
    }

    let _scoped = parser.push_scope(|s| {
        s.is_interactive = false;
        s.suppress_fish_trace = true;
    });

    let mut out = BufferedOutputter::new(Outputter::stdoutput());
    let mut written = false;
    written |= write_title(
        parser,
        &mut out,
        cmd,
        |title_buffer| Osc0WindowTitle(title_buffer),
        L!("fish_title"),
        Some(DEFAULT_TITLE),
    );
    written |= write_title(
        parser,
        &mut out,
        cmd,
        |title_buffer| Osc1TabTitle(title_buffer),
        L!("fish_tab_title"),
        /*fallback_title=*/ None,
    );

    out.reset_text_face();

    if reset_cursor_position && written {
        // Put the cursor back at the beginning of the line (fish-shell issue 2453).
        out.write_bytes(b"\r");
    }
}

/// Runs one prompt command in a subshell and returns its output lines. For the final rendering
/// of a prompt that is a function, the function gets the `--final-rendering` argument, so that
/// it can draw a shorter prompt for the scroll-back.
pub(super) fn exec_prompt_cmd(
    parser: &mut Parser,
    prompt_cmd: &wstr,
    final_prompt: bool,
) -> Vec<WString> {
    let mut output = vec![];
    let prompt_cmd = if final_prompt && function::exists(prompt_cmd, parser) {
        Cow::Owned(prompt_cmd.to_owned() + L!(" --final-rendering"))
    } else {
        Cow::Borrowed(prompt_cmd)
    };
    _ = exec_subshell(&prompt_cmd, parser, Some(&mut output), false);
    output
}

impl Reader<'_> {
    /// Executes the prompt commands: the mode prompt always, and the left and right prompts
    /// when `full_prompt` is set; `final_prompt` marks the rendering before execution. The
    /// output goes into `mode_prompt_buff`, `left_prompt_buff` and `right_prompt_buff`.
    pub(super) fn exec_prompt(&mut self, full_prompt: bool, final_prompt: bool) {
        // Suppress fish_trace while in the prompt.
        let _suppress_trace = self.parser().push_scope(|s| s.suppress_fish_trace = true);

        // Prompts must be run non-interactively.
        let _noninteractive = self.parser().push_scope(|s| s.is_interactive = false);

        // Suppress TTY protocols in a scoped way so that e.g. control-C can cancel the prompt.
        // The handoff tells the reader it wrote, through the stack.
        let mut scoped_tty = TtyHandoff::new(reader_save_screen_state);
        self.lend(|| scoped_tty.disable_tty_protocols());

        // Update the termsize now.
        // This allows prompts to react to $COLUMNS.
        self.update_termsize();

        // The prompts run fish script, which reaches the reader: each runs lent.
        self.mode_prompt_buff.clear();
        if let Some(mode_prompt) = self.with_parser(|parser| {
            function::exists(MODE_PROMPT_FUNCTION_NAME, parser).then(|| {
                // We do not support multiline mode indicators, so just concatenate all of them.
                WString::from_iter(exec_prompt_cmd(
                    parser,
                    MODE_PROMPT_FUNCTION_NAME,
                    final_prompt,
                ))
            })
        }) {
            self.mode_prompt_buff = mode_prompt;
        }

        if full_prompt {
            self.left_prompt_buff.clear();
            self.right_prompt_buff.clear();

            if !self.conf.left_prompt_cmd.is_empty() {
                let left_prompt_cmd = self.conf.left_prompt_cmd.clone();
                self.left_prompt_buff = self.with_parser(|parser| {
                    // Historic compatibility hack.
                    // If the left prompt function is deleted, then use a default prompt instead
                    // of producing an error.
                    let prompt_cmd = if left_prompt_cmd != LEFT_PROMPT_FUNCTION_NAME
                        || function::exists(&left_prompt_cmd, parser)
                    {
                        &left_prompt_cmd
                    } else {
                        DEFAULT_PROMPT
                    };
                    join_strings(&exec_prompt_cmd(parser, prompt_cmd, final_prompt), '\n')
                });

                // Support the SHELL_PROMPT_PREFIX and SHELL_PROMPT_SUFFIX environment
                // variables as standardised by systemd v257. Prepend the prefix and
                // append the suffix to the left prompt so that all prompts
                // automatically pick them up.
                if let Some(prefix) = self.vars().get_unless_empty(L!("SHELL_PROMPT_PREFIX")) {
                    self.left_prompt_buff.insert_utfstr(0, &prefix.as_string());
                }
                if let Some(suffix) = self.vars().get_unless_empty(L!("SHELL_PROMPT_SUFFIX")) {
                    self.left_prompt_buff.push_utfstr(&suffix.as_string());
                }
            }

            // Don't execute the right prompt if it is undefined fish_right_prompt
            let right_prompt_cmd = self.conf.right_prompt_cmd.clone();
            if let Some(right_prompt) = self.with_parser(|parser| {
                (!right_prompt_cmd.is_empty()
                    && (right_prompt_cmd != RIGHT_PROMPT_FUNCTION_NAME
                        || function::exists(&right_prompt_cmd, parser)))
                .then(|| {
                    // Right prompt does not support multiple lines, so just concatenate all of
                    // them.
                    WString::from_iter(exec_prompt_cmd(parser, &right_prompt_cmd, final_prompt))
                })
            }) {
                self.right_prompt_buff = right_prompt;
            }
        }

        let exit_current_script = self.with_parser(|parser| {
            // Write the screen title. Do not reset the cursor position: exec_prompt is called when
            // there may still be output on the line from the previous command (fish-shell issue
            // 2499) and we need our PROMPT_SP hack to work.
            reader_write_title(L!(""), parser, false);

            // Reap jobs but do NOT trigger a repaint.
            // This is to prevent infinite loops in case a job from the prompt triggers a repaint.
            // See fish-shell issue 9796.
            job_reap(parser, true, None);

            // Some prompt may have requested an exit (fish-shell issue 8033).
            std::mem::take(&mut parser.libdata_mut().exit_current_script)
        });
        self.exit_loop_requested |= exit_current_script;
        self.lend(move || drop(scoped_tty));
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{erase_functions, quiet_terminal, with_reader};
    use super::{exec_prompt_cmd, reader_write_title};
    use crate::env::{EnvMode, Environment as _};
    use crate::io::IoChain;
    use crate::parser::{Parser, ParserEnvSetMode};
    use crate::prelude::*;

    /// The functions the prompt tests define, erased after each.
    const PROMPT_FUNCTIONS: &str =
        "fish_title fish_tab_title fish_prompt fish_right_prompt fish_mode_prompt aosh_echo_prompt";

    /// Runs `body` on a reader with a test parser that has the functions
    /// `definitions` defined, writes no title and sends no query; erases the
    /// functions after it.
    fn with_prompt_functions<R>(
        definitions: &str,
        body: impl FnOnce(&mut super::Reader<'_>) -> R,
    ) -> R {
        with_reader("^", |reader| {
            reader.with_parser(quiet_terminal);
            reader.with_parser(|parser| {
                set_local(parser, L!("IFS"), "\n");
            });
            reader.with_parser(|parser| {
                parser.eval(&WString::from_str(definitions), &IoChain::new())
            });
            let result = body(reader);
            reader.with_parser(|parser| {
                erase_functions(parser, PROMPT_FUNCTIONS);
            });
            result
        })
    }

    /// Sets the variable `name` to `value` in the parser's local scope.
    fn set_local(parser: &mut Parser, name: &wstr, value: &str) {
        parser.set_one(
            name,
            ParserEnvSetMode::new(EnvMode::LOCAL),
            WString::from_str(value),
        );
    }

    /// Verifies: REQ-SHELL-391. Technique: partition. Oracle: specification.
    ///
    /// A prompt command's output lines come back one by one, and for the
    /// final rendering a prompt function gets `--final-rendering`, a plain
    /// command nothing.
    #[test]
    fn final_rendering_is_passed_to_prompt_functions_only() {
        with_prompt_functions("function aosh_echo_prompt; echo $argv; end", |reader| {
            reader.with_parser(|parser| {
                let lines = |lines: &[&str]| -> Vec<WString> {
                    lines.iter().copied().map(WString::from_str).collect()
                };
                assert_eq!(
                    exec_prompt_cmd(parser, L!("echo one; echo two"), false),
                    lines(&["one", "two"])
                );
                assert_eq!(
                    exec_prompt_cmd(parser, L!("aosh_echo_prompt"), true),
                    lines(&["--final-rendering"])
                );
                assert_eq!(
                    exec_prompt_cmd(parser, L!("aosh_echo_prompt x"), false),
                    lines(&["x"])
                );
                assert_eq!(
                    exec_prompt_cmd(parser, L!("echo plain"), true),
                    lines(&["plain"])
                );
            });
        });
    }

    /// Verifies: REQ-SHELL-391. Technique: decision-table. Oracle: specification.
    ///
    /// The left prompt keeps its lines and takes `SHELL_PROMPT_PREFIX` and
    /// `SHELL_PROMPT_SUFFIX`; the mode and right prompts are joined into one
    /// line; the final rendering passes `--final-rendering`.
    #[test]
    fn prompts_take_the_prefix_suffix_and_final_rendering() {
        let definitions = "function fish_prompt; echo L1; echo L2 $argv; end
            function fish_right_prompt; echo R1; echo R2; end
            function fish_mode_prompt; echo M1; echo M2; end";
        with_prompt_functions(definitions, |reader| {
            reader.conf.left_prompt_cmd = L!("fish_prompt").to_owned();
            reader.conf.right_prompt_cmd = L!("fish_right_prompt").to_owned();
            reader.with_parser(|parser| {
                set_local(parser, L!("SHELL_PROMPT_PREFIX"), "P>");
            });
            reader.with_parser(|parser| {
                set_local(parser, L!("SHELL_PROMPT_SUFFIX"), "<S");
            });
            reader.exec_prompt(true, false);
            assert_eq!(reader.left_prompt_buff, L!("P>L1\nL2<S"));
            assert_eq!(reader.right_prompt_buff, L!("R1R2"));
            assert_eq!(reader.mode_prompt_buff, L!("M1M2"));
            reader.exec_prompt(true, true);
            assert_eq!(reader.left_prompt_buff, L!("P>L1\nL2 --final-rendering<S"));
            reader.left_prompt_buff = L!("kept").to_owned();
            reader.exec_prompt(false, false);
            assert_eq!(reader.left_prompt_buff, L!("kept"));
            assert_eq!(reader.mode_prompt_buff, L!("M1M2"));
        });
    }

    /// Verifies: REQ-SHELL-391. Technique: partition. Oracle: specification.
    ///
    /// Without a `fish_prompt` function the default prompt ending in `> `
    /// is shown, without a `fish_right_prompt` function no right prompt,
    /// and a right prompt command of another name runs.
    #[test]
    fn missing_prompt_functions_give_the_default_prompts() {
        with_prompt_functions("", |reader| {
            reader.conf.left_prompt_cmd = L!("fish_prompt").to_owned();
            reader.conf.right_prompt_cmd = L!("fish_right_prompt").to_owned();
            reader.right_prompt_buff = L!("stale").to_owned();
            reader.exec_prompt(true, false);
            assert!(reader.left_prompt_buff.ends_with(L!("> ")));
            assert!(reader.right_prompt_buff.is_empty());
            assert!(reader.mode_prompt_buff.is_empty());
            reader.conf.left_prompt_cmd.clear();
            reader.conf.right_prompt_cmd = L!("echo right").to_owned();
            reader.exec_prompt(true, false);
            assert!(reader.left_prompt_buff.is_empty());
            assert_eq!(reader.right_prompt_buff, L!("right"));
        });
    }

    /// Verifies: REQ-SHELL-287. Technique: state-transition. Oracle: invariant.
    ///
    /// An `exit` run by a prompt asks the read loop to end, and is not
    /// left over for the script.
    #[test]
    fn exit_in_a_prompt_ends_the_read_loop() {
        with_prompt_functions("function fish_prompt; exit; end", |reader| {
            reader.conf.left_prompt_cmd = L!("fish_prompt").to_owned();
            assert!(!reader.exit_loop_requested);
            reader.exec_prompt(true, false);
            assert!(reader.exit_loop_requested);
            assert!(!reader.parser().libdata().exit_current_script);
        });
    }

    /// Verifies: REQ-SHELL-391. Technique: partition. Oracle: specification.
    ///
    /// `fish_title` and `fish_tab_title` get the command as their first
    /// argument, and no argument when there is none.
    #[test]
    fn title_functions_get_the_command_as_their_argument() {
        let definitions = "function fish_title; set -g aosh_title_arguments $argv; end
            function fish_tab_title; set -g aosh_tab_title_arguments (count $argv); end";
        with_prompt_functions(definitions, |reader| {
            let arguments = |parser: &Parser, name: &wstr| {
                parser
                    .vars()
                    .get(name)
                    .map(|variable| variable.as_list().to_vec())
            };
            reader.with_parser(|parser| {
                reader_write_title(L!("ls -l 'a b'"), parser, true);
            });
            assert_eq!(
                reader.with_parser(|parser| arguments(parser, L!("aosh_title_arguments"))),
                Some(vec![L!("ls -l 'a b'").to_owned()])
            );
            assert_eq!(
                reader.with_parser(|parser| arguments(parser, L!("aosh_tab_title_arguments"))),
                Some(vec![L!("1").to_owned()])
            );
            reader.with_parser(|parser| {
                reader_write_title(L!(""), parser, false);
            });
            assert_eq!(
                reader.with_parser(|parser| arguments(parser, L!("aosh_title_arguments"))),
                Some(vec![])
            );
            assert_eq!(
                reader.with_parser(|parser| arguments(parser, L!("aosh_tab_title_arguments"))),
                Some(vec![L!("0").to_owned()])
            );
            reader.with_parser(|parser| {
                parser.eval(
                    L!("set -e -g aosh_title_arguments aosh_tab_title_arguments"),
                    &IoChain::new(),
                )
            });
        });
    }
}
