// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/parser.rs`; moved from the parser's module, the
//! message catalogue's look-up cut, the program named by its own name and the
//! event handler's arm that never ran cut.
//!
//! What the parser reports of where it is: the current line of a command with its caret, the
//! backtrace of an error in source text, and the stack trace of the blocks it runs in. It is a
//! module of its own because it only reads the parser's state, which the parser's own module
//! keeps, to describe it to a person.

use std::num::NonZeroU32;

use atomos_aosh_common::{EscapeFlags, EscapeStringStyle, escape_string};

use super::{Block, BlockData, BlockType, Parser};
use crate::{
    env::Environment,
    expand::replace_home_directory_with_tilde,
    parse_constants::{ParseError, ParseErrorList, SOURCE_LOCATION_UNKNOWN},
    parse_tree::SourceLineCache,
    prelude::*,
};

impl Parser {
    /// Returns a string describing the current parser position in the format `FILENAME (line
    /// LINE_NUMBER): LINE`. Example:
    ///
    /// `init.fish (line 127): ls|grep pancake`
    pub fn current_line(&self) -> WString {
        let lineno = self.lineno_for_display();
        let file = self.current_filename();

        let mut prefix = WString::new();

        // If we are not going to print a stack trace, at least print the line number and filename.
        if !self.is_interactive() || self.is_function() {
            if let Some(file) = file {
                prefix.push_utfstr(&sprintf!(
                    "%s (line %d)",
                    &user_presentable_path(&file, self.vars()),
                    lineno
                ));
            } else if self.libdata().within_fish_init {
                prefix.push_utfstr(&sprintf!("Startup (line %d)", lineno));
            } else {
                prefix.push_utfstr(&sprintf!("Standard input (line %d)", lineno));
            }
        }

        let skip_caret = self.is_interactive() && !self.is_function();

        // Use an error with empty text.
        let mut line_info = {
            let node_ref = self.current_node.borrow();
            let Some(node_ref) = node_ref.as_ref() else {
                return WString::new();
            };
            let Some(source_offset) = node_ref.source_offset() else {
                return WString::new();
            };
            let empty_error = ParseError {
                source_start: source_offset,
                ..Default::default()
            };

            empty_error.describe_with_prefix(
                node_ref.source_str(),
                &prefix,
                self.is_interactive(),
                skip_caret,
            )
        };
        if !line_info.is_empty() {
            line_info.push('\n');
        }

        line_info.push_utfstr(&self.stack_trace());
        line_info
    }

    /// The description of the first of `errors` in the source text `src` -- the file and line
    /// it is in (or the program's name), the line with a caret under the error -- followed by
    /// the stack trace; empty if there is no error.
    pub fn get_backtrace(&self, src: &wstr, errors: &ParseErrorList) -> WString {
        let Some(error) = errors.first() else {
            return WString::new();
        };

        // Determine if we want to try to print a caret to point at the source error. The
        // error.source_start <= src.len() check is due to the nasty way that slices work, which is
        // by rewriting the source.
        let mut which_line = 0;
        let mut skip_caret = true;
        if error.source_start != SOURCE_LOCATION_UNKNOWN && error.source_start <= src.len() {
            // Determine which line we're on.
            which_line = 1 + src[..error.source_start]
                .chars()
                .filter(|c| *c == '\n')
                .count();

            // Don't include the caret if we're interactive, this is the first line of text, and our
            // source is at its beginning, because then it's obvious.
            skip_caret = self.is_interactive() && which_line == 1 && error.source_start == 0;
        }

        let prefix = if let Some(filename) = self.current_filename() {
            if which_line > 0 {
                sprintf!(
                    "%s (line %u)",
                    user_presentable_path(&filename, self.vars()),
                    which_line
                )
            } else {
                user_presentable_path(&filename, self.vars())
            }
        } else {
            // The program's name, as every message of its own says it.
            crate::common::PROGRAM_NAME
                .get()
                .copied()
                .unwrap_or(L!("aosh"))
                .to_owned()
        };

        let mut output =
            error.describe_with_prefix(src, &prefix, self.is_interactive(), skip_caret);
        if !output.is_empty() {
            output.push('\n');
        }
        output.push_utfstr(&self.stack_trace());
        output
    }

    /// Return a string representing the current stack trace.
    pub fn stack_trace(&self) -> WString {
        let mut line_cache = SourceLineCache::default();
        self.blocks_iter_rev()
            // Stop at event handler. No reason to believe that any other code is relevant.
            // It might make sense in the future to continue printing the stack trace of the code
            // that invoked the event, if this is a programmatic event, but we can't currently
            // detect that.
            .take_while(|b| b.typ() != BlockType::Event)
            .fold(WString::new(), |mut trace, b| {
                append_block_description_to_stack_trace(self, b, &mut trace, &mut line_cache);
                trace
            })
    }
}

// Given a file path, return something nicer. Currently we just "unexpand" tildes.
fn user_presentable_path(path: &wstr, vars: &dyn Environment) -> WString {
    replace_home_directory_with_tilde(path, vars)
}

/// Append stack trace info for the block `b` to `trace`.
fn append_block_description_to_stack_trace(
    parser: &Parser,
    b: &Block,
    trace: &mut WString,
    line_cache: &mut SourceLineCache,
) {
    let mut print_source_location = false;
    match b.typ() {
        BlockType::FunctionCall { .. } => {
            let Some(BlockData::Function { name, args, .. }) = b.data() else {
                unreachable!(
                    "a function call's block keeps its function's data, as \
                     Block::function_block makes it"
                )
            };
            trace.push_utfstr(&sprintf!("in function '%s'", name));
            // Print arguments on the same line.
            let mut args_str = WString::new();
            for arg in args {
                if !args_str.is_empty() {
                    args_str.push(' ');
                }
                // We can't quote the arguments because we print this in quotes.
                // As a special-case, add the empty argument as "".
                if arg.is_empty() {
                    args_str.push_str("\"\"");
                } else {
                    args_str.push_utfstr(&escape_string(
                        arg,
                        EscapeStringStyle::Script(EscapeFlags {
                            no_quoted: true,
                            ..Default::default()
                        }),
                    ));
                }
            }
            if !args_str.is_empty() {
                trace.push(' ');
                // TODO: Escape these.
                trace.push_utfstr(&sprintf!("with arguments '%s'", args_str));
            }
            trace.push('\n');
            print_source_location = true;
        }
        BlockType::Subst => {
            trace.push_utfstr(&L!("in command substitution"));
            trace.push('\n');
            print_source_location = true;
        }
        BlockType::Source => {
            let Some(BlockData::Source { file, .. }) = b.data() else {
                unreachable!(
                    "a sourced file's block keeps the file's data, as Block::source_block makes it"
                )
            };
            let source_dest = file;
            trace.push_utfstr(&sprintf!(
                "from sourcing file %s",
                &user_presentable_path(source_dest, parser.vars())
            ));
            trace.push('\n');
            print_source_location = true;
        }
        // `stack_trace`, this function's one caller, stops before an event handler's block, so
        // fish's arm describing one ("in event handler: ...") never ran and is gone.
        BlockType::Event
        | BlockType::Top
        | BlockType::Begin
        | BlockType::SwitchBlock
        | BlockType::WhileBlock
        | BlockType::ForBlock
        | BlockType::IfBlock
        | BlockType::Breakpoint
        | BlockType::VariableAssignment => {}
    }

    if print_source_location {
        if let Some(file) = b.src_filename.as_ref() {
            trace.push_utfstr(&sprintf!(
                "\tcalled on line %d of file %s\n",
                b.src_lineno(line_cache).map_or(0, NonZeroU32::get),
                user_presentable_path(file, parser.vars())
            ));
        } else if parser.libdata().within_fish_init {
            trace.push_str("\tcalled during startup\n");
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::io::{IoBufferfill, IoChain};
    use crate::parser::Parser;
    use crate::prelude::*;

    /// What `script` writes to its standard output, evaluated by `parser`.
    fn captured(parser: &mut Parser, script: &wstr) -> String {
        let filler = IoBufferfill::create().expect("a buffer for the script's output");
        let mut io = IoChain::new();
        io.push(filler.clone());
        parser.eval(script, &io);
        let output = IoBufferfill::finish(filler).newline_serialised();
        String::from_utf8(output).expect("the scripts write UTF-8")
    }

    /// The name of a file no test creates, which `eval_file_wstr` is told it reads.
    const NOWHERE: &str = "/aosh-parser-b-nowhere/defs.fish";

    /// What `src` writes to its standard output, evaluated by `parser` as the file
    /// [`NOWHERE`], and what the evaluation answers.
    fn captured_file(
        parser: &mut Parser,
        src: &str,
    ) -> (Result<crate::parser::EvalRes, WString>, String) {
        let filler = IoBufferfill::create().expect("a buffer for the file's output");
        let mut io = IoChain::new();
        io.push(filler.clone());
        let res = parser.eval_file_wstr(
            WString::from(src),
            std::sync::Arc::new(WString::from(NOWHERE)),
            &io,
            None,
        );
        let output = IoBufferfill::finish(filler).newline_serialised();
        (
            res,
            String::from_utf8(output).expect("the files write UTF-8"),
        )
    }

    mod traces {
        use std::os::fd::AsRawFd as _;

        use nix::sys::memfd::{MFdFlags, memfd_create};

        use super::{NOWHERE, captured, captured_file};
        use crate::prelude::*;
        use crate::tests::prelude::{TestParser, serial, test_init};

        /// Verifies: REQ-SHELL-441. Technique: scenario. Oracle: reference.
        ///
        /// fish's checks/status.fish and checks/cd.fish: each function call names its
        /// arguments (the empty one as `""`) and the line and file it was called on, a command
        /// substitution says so, and a sourced file closes the trace.
        #[test]
        fn stack_trace_names_calls_substitutions_and_the_sourced_file() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new().suppressing_stderr();
            let (res, said) = captured_file(
                &mut parser,
                "function aosh_b_tr\n    status stack-trace\nend\naosh_b_tr 'a b' ''\n\
                 printf '%s\\n' (status stack-trace)\nstatus filename\nstatus line-number\n",
            );
            assert!(res.is_ok());
            assert_eq!(
                said,
                format!(
                    "in function 'aosh_b_tr' with arguments 'a\\ b \"\"'\n\
                     \tcalled on line 4 of file {NOWHERE}\n\
                     from sourcing file {NOWHERE}\n\
                     in command substitution\n\
                     \tcalled on line 5 of file {NOWHERE}\n\
                     from sourcing file {NOWHERE}\n\
                     {NOWHERE}\n7\n"
                )
            );
        }

        /// Verifies: REQ-SHELL-441. Technique: scenario. Oracle: reference.
        ///
        /// fish's checks/test.fish: an error of `test` in a function shows the file and line
        /// of the command, the line with a caret, and the stack trace.
        #[test]
        fn builtin_error_in_a_function_shows_the_file_line_caret_and_trace() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new().suppressing_stderr();
            let (res, said) = captured_file(
                &mut parser,
                "function aosh_b_t\n    test $argv[1] -eq 5\nend\naosh_b_t foo 2>&1\n",
            );
            assert!(res.is_ok());
            assert_eq!(
                said,
                format!(
                    "Argument is not a number: 'foo'\n\
                     {NOWHERE} (line 2): \n    test $argv[1] -eq 5\n    ^\n\
                     in function 'aosh_b_t' with arguments 'foo'\n\
                     \tcalled on line 4 of file {NOWHERE}\n\
                     from sourcing file {NOWHERE}\n"
                )
            );
        }

        /// Verifies: REQ-SHELL-441. Technique: partition. Oracle: reference.
        ///
        /// fish's checks/broken-config.fish: during startup a call is "called during
        /// startup", and an error outside any file is placed at "Startup".
        #[test]
        fn errors_during_startup_are_placed_at_startup() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new().suppressing_stderr();
            parser.libdata_mut().within_fish_init = true;
            let said = captured(
                &mut parser,
                L!(
                    "function aosh_b_init\n    status stack-trace\nend\naosh_b_init\n\
                    test 1 -eq foo 2>&1\n"
                ),
            );
            parser.libdata_mut().within_fish_init = false;
            assert_eq!(
                said,
                "in function 'aosh_b_init'\n\tcalled during startup\n\
                 Argument is not a number: 'foo'\n\
                 Startup (line 5): \ntest 1 -eq foo 2>&1\n^\n"
            );
        }

        /// Verifies: REQ-SHELL-441. Technique: decision-table. Oracle: specification.
        ///
        /// Interactively, an error in a function still shows its line and caret, while one in
        /// the command line typed shows neither, the person seeing the line already.
        #[test]
        fn interactive_errors_show_the_line_only_inside_a_function() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new().suppressing_stderr();
            let interactive = parser.push_scope(|s| s.is_interactive = true);
            let said = captured(
                &mut parser,
                L!(
                    "function aosh_b_ifn\n    test 1 -eq foo\nend\naosh_b_ifn 2>&1\n\
                    test 2 -eq bar 2>&1\n"
                ),
            );
            drop(interactive);
            assert_eq!(
                said,
                "Argument is not a number: 'foo'\n\
                 Standard input (line 2): \n    test 1 -eq foo\n    ^\n\
                 in function 'aosh_b_ifn'\n\
                 Argument is not a number: 'bar'\n"
            );
        }

        /// Verifies: REQ-SHELL-441. Technique: scenario. Oracle: observation.
        ///
        /// The trace of an event handler ends at the event: the function that emitted it is
        /// not part of it.
        #[test]
        fn stack_trace_of_an_event_handler_stops_at_the_event() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new().suppressing_stderr();
            let said = captured(
                &mut parser,
                L!("function aosh_b_handler --on-event aosh_b_traced_ev\n\
                        set -g aosh_b_handler_trace (status stack-trace)\n\
                    end\n\
                    function aosh_b_emitter\n    emit aosh_b_traced_ev one\nend\n\
                    aosh_b_emitter\n\
                    printf '%s\\n' $aosh_b_handler_trace\n\
                    functions -e aosh_b_handler aosh_b_emitter\n\
                    set -e aosh_b_handler_trace\n"),
            );
            assert_eq!(
                said,
                "in command substitution\nin function 'aosh_b_handler' with arguments 'one'\n"
            );
        }

        /// Verifies: REQ-SHELL-9. Technique: partition. Oracle: reference.
        ///
        /// fish's checks/status.fish: `status function` names the function it runs in, or
        /// says "Not a function"; at level 0, with no breakpoint, there is none.
        #[test]
        fn status_function_names_the_function_running() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new().suppressing_stderr();
            let said = captured(
                &mut parser,
                L!(
                    "function aosh_b_inner\n    status function\n    status -L 0 function\nend\n\
                    function aosh_b_outer\n    aosh_b_inner\nend\n\
                    aosh_b_outer\nstatus function\n"
                ),
            );
            assert_eq!(said, "aosh_b_inner\nNot a function\nNot a function\n");
        }

        /// Verifies: REQ-SHELL-9. Technique: scenario. Oracle: specification.
        ///
        /// In a file `source` reads, `status filename` names the file and `status
        /// line-number` the line; a function that sources a file is not the function the
        /// file runs in.
        #[test]
        fn sourced_file_knows_its_name_and_line_but_not_its_caller() {
            let _serial = serial();
            test_init();
            let script = memfd_create(c"sourced.fish", MFdFlags::MFD_CLOEXEC)
                .expect("a memory file for the script");
            let name = format!("/proc/self/fd/{}", script.as_raw_fd());
            std::fs::write(
                &name,
                "status filename\nstatus line-number\nstatus function\n",
            )
            .expect("the memory file is writable");
            let mut parser = TestParser::new().suppressing_stderr();
            let said = captured(
                &mut parser,
                &WString::from(format!(
                    "source '{name}'\nfunction aosh_b_sourcer\n    source '{name}'\nend\n\
                     aosh_b_sourcer\n"
                )),
            );
            drop(script);
            assert_eq!(
                said,
                format!("{name}\n2\nNot a function\n{name}\n2\nNot a function\n")
            );
        }
    }

    mod blocks {
        use std::sync::Arc;

        use crate::ast;
        use crate::parse_constants::{ParseError, ParseTreeFlags, SOURCE_LOCATION_UNKNOWN};
        use crate::parse_tree::ParsedSource;
        use crate::parser::{Block, BlockType};
        use crate::prelude::*;
        use crate::tests::prelude::{TestParser, serial, test_init};

        /// Verifies: REQ-SHELL-441. Technique: partition. Oracle: observation.
        ///
        /// A current node with no range in the source (a pipeline missing from an
        /// unterminated script) gives no current line.
        #[test]
        fn current_node_with_no_range_gives_no_current_line() {
            let _serial = serial();
            test_init();
            let parser = TestParser::new();
            let flags = ParseTreeFlags {
                leave_unterminated: true,
                ..ParseTreeFlags::default()
            };
            let src = WString::from("true &&");
            let tree = ast::parse(&src, flags, None);
            let ps = Arc::new(ParsedSource::new(src, tree));
            let missing = ps
                .top_job_list()
                .child_ref(|list| &list[0].continuations[0].job);
            assert_eq!(missing.source_offset(), None);
            let node = parser.current_node.scoped_replace(Some(missing));
            assert_eq!(parser.current_line(), L!(""));
            drop(node);
        }

        /// Verifies: REQ-SHELL-441. Technique: boundary. Oracle: specification.
        ///
        /// A backtrace of no error is empty; one whose place is unknown or past the source
        /// names the file alone, with no line and no caret; one with no text and no place
        /// is the stack trace alone.
        #[test]
        fn backtrace_of_an_error_with_no_place_names_the_file_alone() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new();
            assert_eq!(parser.get_backtrace(L!("echo"), &vec![]), L!(""));
            let file = parser
                .current_filename
                .scoped_replace(Some(Arc::new(L!("/aosh-b/back.fish").to_owned())));
            for start in [SOURCE_LOCATION_UNKNOWN, 50] {
                let error = ParseError {
                    text: L!("aosh_b trouble").to_owned(),
                    source_start: start,
                    ..ParseError::default()
                };
                assert_eq!(
                    parser.get_backtrace(L!("echo"), &vec![error]),
                    L!("/aosh-b/back.fish: aosh_b trouble\n")
                );
            }
            drop(file);
            let call = parser.push_block(Block::function_block(
                L!("aosh_b_bt").to_owned(),
                vec![L!("a").to_owned()],
                true,
            ));
            let silent = ParseError {
                source_start: SOURCE_LOCATION_UNKNOWN,
                ..ParseError::default()
            };
            assert_eq!(
                parser.get_backtrace(L!("echo"), &vec![silent]),
                L!("in function 'aosh_b_bt' with arguments 'a'\n")
            );
            parser.pop_block(call);
        }

        /// Verifies: REQ-SHELL-441. Technique: state-transition. Oracle: invariant.
        ///
        /// A function call's block made with no function's data breaks the stack trace's
        /// invariant.
        #[test]
        #[should_panic(expected = "a function call's block keeps its function's data")]
        fn stack_trace_of_a_function_block_with_no_data_panics() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new();
            parser.push_block(Block::new(BlockType::FunctionCall { shadows: false }));
            _ = parser.stack_trace();
        }

        /// Verifies: REQ-SHELL-441. Technique: state-transition. Oracle: invariant.
        ///
        /// A sourced file's block made with no file breaks the stack trace's invariant.
        #[test]
        #[should_panic(expected = "a sourced file's block keeps the file's data")]
        fn stack_trace_of_a_source_block_with_no_file_panics() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new();
            parser.push_block(Block::new(BlockType::Source));
            _ = parser.stack_trace();
        }
    }
}
