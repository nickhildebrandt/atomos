// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/parser.rs`; moved from the parser's module, the
//! execution context made over the parse tree the node reference holds, and
//! its items documented.
//!
//! The parser's entry points that parse source text and evaluate it -- at the top level, as a
//! command substitution or as a sourced file -- and the expansion of an argument list. They
//! are a module of their own because they are the one way into an evaluation, apart from the
//! state the evaluation runs in (the parser's own module) and what the parser reports of where
//! it is (`trace`).

use std::sync::Arc;

use super::{Block, BlockType, CancelBehaviour, EvalRes, Parser};
use crate::{
    ast::{self, Castable, Node},
    builtins::STATUS_ILLEGAL_CMD,
    common::CancelChecker,
    complete::CompletionList,
    env::Statuses,
    expand::{ExpandFlags, expand_string},
    io::IoChain,
    operation_context::OperationContext,
    parse_constants::{ParseErrorList, ParseTreeFlags},
    parse_execution::{EndExecutionReason, ExecutionContext},
    parse_tree::{NodeRef, ParsedSourceRef, parse_source},
    prelude::*,
    proc::{JobGroupRef, ProcStatus, job_reap},
    signal::{RawSignal, signal_check_cancel, signal_clear_cancel},
};

impl Parser {
    /// Evaluate the source text `cmd` at the top level with the redirections `io`, as
    /// [`Parser::eval_with`] does.
    pub fn eval(&mut self, cmd: &wstr, io: &IoChain) -> EvalRes {
        self.eval_with(cmd, io, None, BlockType::Top)
    }

    /// Evaluate the expressions contained in cmd.
    ///
    /// \param `cmd` the string to evaluate
    /// \param `io` io redirections to perform on all started jobs
    /// \param `job_group` if set, the job group to give to spawned jobs.
    /// \param `block_type` The type of block to push on the block stack, which must be either 'top'
    /// or 'subst'.
    /// Return the result of evaluation.
    pub fn eval_with(
        &mut self,
        cmd: &wstr,
        io: &IoChain,
        job_group: Option<&JobGroupRef>,
        block_type: BlockType,
    ) -> EvalRes {
        // Parse the source into a tree, if we can.
        let mut error_list = ParseErrorList::new();
        if let Some(ps) = parse_source(
            cmd.to_owned(),
            ParseTreeFlags::default(),
            Some(&mut error_list),
        ) {
            return self.eval_parsed_source(&ps, io, job_group, block_type);
        }

        // Get a backtrace. This includes the message.
        let backtrace_and_desc = self.get_backtrace(cmd, &error_list);

        if !self.test_only_suppress_stderr() {
            // Print it.
            eprintf!("%s\n", backtrace_and_desc);
        }

        // Set a valid status.
        self.set_last_statuses(Statuses::just(STATUS_ILLEGAL_CMD));
        let break_expand = true;
        EvalRes {
            status: ProcStatus::from_exit_code(STATUS_ILLEGAL_CMD),
            break_expand,
            ..Default::default()
        }
    }

    /// Evaluate the parsed source ps.
    /// Because the source has been parsed, a syntax error is impossible.
    ///
    /// # Panics
    ///
    /// If `block_type` is neither `Top` nor `Subst`, which is the caller's error.
    pub fn eval_parsed_source(
        &mut self,
        ps: &ParsedSourceRef,
        io: &IoChain,
        job_group: Option<&JobGroupRef>,
        block_type: BlockType,
    ) -> EvalRes {
        assert!(matches!(block_type, BlockType::Top | BlockType::Subst));
        let job_list = ps.top_job_list();
        if job_list.is_empty() {
            let status = ProcStatus::from_exit_code(self.last_status());
            EvalRes {
                status,
                break_expand: false,
                was_empty: true,
                no_status: true,
            }
        } else {
            // Execute the top job list.
            self.eval_node(&job_list, io, job_group, block_type)
        }
    }

    /// Parse the source text `src` and evaluate it in a block of `block_type`, with the
    /// redirections `io` and, if set, the job group `job_group`.
    ///
    /// # Errors
    ///
    /// If `src` does not parse: the error's description with the stack trace, as
    /// [`Parser::get_backtrace`] writes it; nothing is evaluated then.
    pub fn eval_wstr(
        &mut self,
        src: WString,
        io: &IoChain,
        job_group: Option<&JobGroupRef>,
        block_type: BlockType,
    ) -> Result<EvalRes, WString> {
        use crate::parse_tree::ParsedSource;
        use crate::parse_util::detect_parse_errors_in_ast;
        let mut errors = vec![];
        let ast = ast::parse(&src, ParseTreeFlags::default(), Some(&mut errors));
        let mut errored = ast.errored();
        if !errored {
            errored = detect_parse_errors_in_ast(&ast, &src, Some(&mut errors)).is_err();
        }
        if errored {
            let sb = self.get_backtrace(&src, &errors);
            return Err(sb);
        }

        // Construct a parsed source ref.
        // Be careful to transfer ownership, this could be a very large string.
        let ps = Arc::new(ParsedSource::new(src, ast));
        Ok(self.eval_parsed_source(&ps, io, job_group, block_type))
    }

    /// Evaluate the source text `src` of the file `filename` at the top level, in a block of
    /// the sourced file, not interactively, as `source` does.
    ///
    /// # Errors
    ///
    /// If `src` does not parse, as [`Parser::eval_wstr`] says.
    pub fn eval_file_wstr(
        &mut self,
        src: WString,
        filename: Arc<WString>,
        io: &IoChain,
        job_group: Option<&JobGroupRef>,
    ) -> Result<EvalRes, WString> {
        let _interactive_push = self.push_scope(|s| s.is_interactive = false);
        let sb = self.push_block(Block::source_block(filename.clone()));
        let _filename_push = self.current_filename.scoped_replace(Some(filename));

        let ret = self.eval_wstr(src, io, job_group, BlockType::Top);

        self.pop_block(sb);
        self.libdata_mut().exit_current_script = false;
        ret
    }

    /// Evaluates a node.
    /// The node type must be `ast::Statement` or `ast::JobList`.
    ///
    /// # Panics
    ///
    /// If `block_type` is neither `Top` nor `Subst`, or the node is neither a statement nor a
    /// job list, which is the caller's error.
    pub fn eval_node<T: Node + Castable>(
        &mut self,
        node: &NodeRef<T>,
        block_io: &IoChain,
        job_group: Option<&JobGroupRef>,
        block_type: BlockType,
    ) -> EvalRes {
        // Only certain blocks are allowed.
        assert!(
            matches!(block_type, BlockType::Top | BlockType::Subst),
            "Invalid block type"
        );

        // If fish itself got a cancel signal, then we want to unwind back to the parser which
        // has a Clear cancellation behavior.
        // Note this only happens in interactive sessions. In non-interactive sessions, SIGINT will
        // cause fish to exit.
        let sig = signal_check_cancel();
        if sig != 0 {
            if self.cancel_behaviour == CancelBehaviour::Clear && self.block_list.is_empty() {
                signal_clear_cancel();
            } else {
                return EvalRes::new(ProcStatus::from_signal(RawSignal::new(sig)));
            }
        }

        // A helper to detect if we got a signal.
        // This includes both signals sent to fish (user hit control-C while fish is foreground) and
        // signals from the job group (e.g. some external job terminated with SIGQUIT).
        let jg = job_group.cloned();
        let check_cancel_signal = move || {
            // Did fish itself get a signal?
            let sig = signal_check_cancel();
            if sig != 0 {
                return Some(RawSignal::new(sig));
            }
            // Has this job group been cancelled?
            jg.as_ref().and_then(|jg| jg.get_cancel_signal())
        };

        // If we have a job group which is cancelled, then do nothing.
        if let Some(sig) = check_cancel_signal() {
            return EvalRes::new(ProcStatus::from_signal(sig));
        }

        job_reap(self, false, Some(block_io)); // not sure why we reap jobs here

        // Start it up
        let scope_block = self.push_block(Block::scope_block(block_type));

        // Restore the current pipeline node.
        let restore_current_node = self.current_node.scoped_replace(None);

        let op_ctx = &mut self.context();
        // Propagate our job group.
        op_ctx.job_group = job_group.cloned();
        // Replace the context's cancel checker with one that checks the job group's signal.
        let cancel_checker: CancelChecker = Box::new(move || check_cancel_signal().is_some());
        op_ctx.cancel_checker = cancel_checker;

        // Check the exec count so we know if anything got executed.
        let exec_counts = |ctx: &mut OperationContext<'_>| {
            let ld = ctx.parser().libdata();
            (ld.exec_count, ld.status_count)
        };
        let (prev_exec_count, prev_status_count) = exec_counts(op_ctx);
        // Execute in a new execution context, which borrows the parsed source the node
        // reference holds, and the node from it, and seeks the nodes it keeps from it on.
        let (reason, execution_cancel_signal) = {
            use ast::Kind::{JobList, Statement};
            let mut execution_ctx = ExecutionContext::at(node, block_io.clone());
            let reason = match (**node).kind() {
                Statement(node) => execution_ctx.eval_statement(op_ctx, node, Some(scope_block)),
                JobList(node) => execution_ctx.eval_job_list(op_ctx, node, scope_block),
                _ => unreachable!(
                    "eval_node runs a statement or a job list alone, as its callers pass"
                ),
            };
            (reason, execution_ctx.cancel_signal())
        };
        let (new_exec_count, new_status_count) = exec_counts(op_ctx);

        drop(restore_current_node);
        self.pop_block(scope_block);

        job_reap(self, false, Some(block_io)); // reap again

        let sig = signal_check_cancel();
        if sig != 0 {
            EvalRes::new(ProcStatus::from_signal(RawSignal::new(sig)))
        } else if let Some(sig) = execution_cancel_signal {
            EvalRes::new(ProcStatus::from_signal(sig))
        } else {
            let status = ProcStatus::from_exit_code(self.last_status());
            let break_expand = reason == EndExecutionReason::Error;
            EvalRes {
                status,
                break_expand,
                was_empty: !break_expand && prev_exec_count == new_exec_count,
                no_status: prev_status_count == new_status_count,
            }
        }
    }

    /// Evaluate line as a list of parameters, i.e. tokenize it and perform parameter expansion and
    /// cmdsubst execution on the tokens. Errors are ignored. If a parser is provided, it is used
    /// for command substitution expansion.
    pub fn expand_argument_list(
        arg_list_src: &wstr,
        flags: ExpandFlags,
        ctx: &mut OperationContext<'_>,
    ) -> CompletionList {
        // Parse the string as an argument list.
        let ast = ast::parse_argument_list(arg_list_src, ParseTreeFlags::default(), None);
        if ast.errored() {
            // Failed to parse. Here we expect to have reported any errors in test_args.
            return vec![];
        }

        // Get the root argument list and extract arguments from it.
        let mut result = vec![];
        for arg in &ast.top().arguments {
            let arg_src = arg.source(arg_list_src);
            if expand_string(arg_src.to_owned(), &mut result, flags, ctx, None).failed() {
                break; // failed to expand a string
            }
        }
        result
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

    mod evaluation {
        use libc::SIGINT;
        use nix::sys::signal::{Signal, raise};

        use super::{NOWHERE, captured, captured_file};
        use crate::builtins::STATUS_ILLEGAL_CMD;
        use crate::env::Statuses;
        use crate::expand::{CmdsubstMode, ExpandFlags};
        use crate::io::{IoBufferfill, IoChain};
        use crate::job_group::JobGroup;
        use crate::parse_constants::ParseTreeFlags;
        use crate::parse_tree::parse_source;
        use crate::parser::{BlockType, Parser};
        use crate::prelude::*;
        use crate::reader::reader_reset_interrupted;
        use crate::signal::{
            RawSignal, signal_clear_cancel, signal_reset_handlers, signal_set_handlers,
        };
        use crate::tests::prelude::{TestParser, serial, test_init};

        /// The message of a backtrace after the prefix that names where it is from.
        fn message(backtrace: &wstr) -> String {
            let text = backtrace.to_string();
            let (_, rest) = text.split_once(": ").expect("a backtrace has a prefix");
            rest.to_owned()
        }

        /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: reference.
        ///
        /// fish's checks/syntax-error-location.fish: source text that does not parse is
        /// refused with its error, its line and a caret, and nothing of it runs.
        #[test]
        fn eval_wstr_refuses_source_that_does_not_parse() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new().suppressing_stderr();
            let unparsed = parser
                .eval_wstr(
                    WString::from("echo ("),
                    &IoChain::new(),
                    None,
                    BlockType::Top,
                )
                .expect_err("an unterminated substitution does not parse");
            assert_eq!(
                message(&unparsed),
                "Unexpected end of string, expecting ')'\necho (\n     ^\n"
            );
            let misplaced = parser
                .eval_wstr(
                    WString::from("echo foo | exec grep"),
                    &IoChain::new(),
                    None,
                    BlockType::Top,
                )
                .expect_err("exec in a pipeline is refused");
            assert!(
                message(&misplaced).starts_with(
                    "The 'exec' command can not be used in a pipeline\necho foo | exec grep\n"
                ),
                "{}",
                message(&misplaced)
            );
        }

        /// Verifies: REQ-SHELL-9. Technique: partition. Oracle: specification.
        #[test]
        fn eval_wstr_runs_source_that_parses() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new().suppressing_stderr();
            let filler = IoBufferfill::create().expect("a buffer for the output");
            let mut io = IoChain::new();
            io.push(filler.clone());
            let res = parser
                .eval_wstr(WString::from("echo wstr; false"), &io, None, BlockType::Top)
                .expect("the source parses");
            assert_eq!(IoBufferfill::finish(filler).newline_serialised(), b"wstr\n");
            assert_eq!(res.status.status_value(), 1);
        }

        /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: reference.
        ///
        /// fish's checks/syntax-error-location.fish: a file that does not parse is refused
        /// with the file and line of its error, the caret, and the file it was sourced from.
        #[test]
        fn eval_file_wstr_refuses_a_file_that_does_not_parse() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new().suppressing_stderr();
            let (res, said) = captured_file(&mut parser, "function aosh_b_unended\n");
            assert_eq!(
                res.expect_err("a function with no end does not parse"),
                WString::from(format!(
                    "{NOWHERE} (line 1): Missing end to balance this function definition\n\
                     function aosh_b_unended\n^~~~~~~^\nfrom sourcing file {NOWHERE}\n"
                ))
            );
            assert_eq!(said, "");
            assert_eq!(parser.blocks_size(), 0);
        }

        /// Verifies: REQ-SHELL-9. Technique: scenario. Oracle: specification.
        ///
        /// `exit` in a sourced file skips the rest of the file, with its status, but does not
        /// end the evaluation that sourced it (`doc_src/cmds/exit.rst`).
        #[test]
        fn exit_in_a_file_ends_the_file_alone() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new().suppressing_stderr();
            let (res, said) = captured_file(&mut parser, "echo one\nexit 3\necho two\n");
            let res = res.expect("the file parses");
            assert_eq!(said, "one\n");
            assert_eq!(res.status.status_value(), 3);
            assert!(!parser.libdata().exit_current_script);
        }

        /// Verifies: REQ-SHELL-7. Technique: partition. Oracle: specification.
        ///
        /// `eval` of source that does not parse ends with the status of an illegal command
        /// and the expansion broken, printing its error.
        #[test]
        fn eval_of_source_that_does_not_parse_ends_with_illegal_command() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new();
            let res = parser.eval(L!("echo (aosh_b_never"), &IoChain::new());
            assert_eq!(res.status.status_value(), STATUS_ILLEGAL_CMD);
            assert!(res.break_expand);
            assert_eq!(parser.last_status(), STATUS_ILLEGAL_CMD);
            let mut quiet = TestParser::new().suppressing_stderr();
            let res = quiet.eval(L!("echo (aosh_b_never"), &IoChain::new());
            assert_eq!(res.status.status_value(), STATUS_ILLEGAL_CMD);
        }

        /// Verifies: REQ-SHELL-9. Technique: boundary. Oracle: specification.
        ///
        /// Source with no job runs nothing, sets no status and keeps the last one.
        #[test]
        fn eval_of_source_with_no_job_keeps_the_last_status() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new().suppressing_stderr();
            parser.set_last_statuses(Statuses::just(3));
            let res = parser.eval(L!("# nothing but a comment\n"), &IoChain::new());
            assert_eq!(res.status.status_value(), 3);
            assert!(res.was_empty && res.no_status && !res.break_expand);
        }

        /// Verifies: REQ-SHELL-12. Technique: state-transition. Oracle: specification.
        ///
        /// A SIGINT the Shell got before an evaluation starts ends it at once with the
        /// signal, for a parser that returns the signal to its caller.
        #[test]
        fn pending_sigint_stops_an_evaluation_before_it_starts() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new().suppressing_stderr();
            signal_set_handlers(false);
            raise(Signal::SIGINT).expect("a thread may signal itself");
            let res = captured_status(&mut parser, L!("echo never"), None);
            signal_reset_handlers();
            reader_reset_interrupted();
            signal_clear_cancel();
            assert_eq!(res, (String::new(), Some(SIGINT)));
        }

        /// Verifies: REQ-SHELL-12. Technique: state-transition. Oracle: specification.
        ///
        /// An evaluation in a job group already cancelled by a signal runs nothing and ends
        /// with that signal.
        #[test]
        fn cancelled_job_group_stops_an_evaluation_before_it_starts() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new().suppressing_stderr();
            let group = JobGroup::create(L!("aosh_b_cancelled").to_owned(), false);
            group.cancel_with_signal(RawSignal::new(SIGINT));
            let res = captured_status(&mut parser, L!("echo never"), Some(&group));
            assert_eq!(res, (String::new(), Some(SIGINT)));
        }

        /// What `script` writes, evaluated by `parser` in `group`, and the signal it ended by,
        /// if any.
        fn captured_status(
            parser: &mut Parser,
            script: &wstr,
            group: Option<&crate::proc::JobGroupRef>,
        ) -> (String, Option<i32>) {
            let filler = IoBufferfill::create().expect("a buffer for the output");
            let mut io = IoChain::new();
            io.push(filler.clone());
            let res = parser.eval_with(script, &io, group, BlockType::Top);
            let said = IoBufferfill::finish(filler).newline_serialised();
            let signal = res.status.signal_exited().then(|| res.status.signal_code());
            (
                String::from_utf8(said).expect("the script writes UTF-8"),
                signal,
            )
        }

        /// Verifies: REQ-SHELL-4. Technique: partition. Oracle: specification.
        ///
        /// An argument list that does not parse expands to nothing, and expansion stops at
        /// the first argument that fails to expand.
        #[test]
        fn argument_list_expansion_stops_at_an_error() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new().suppressing_stderr();
            let unparsed = Parser::expand_argument_list(
                L!("alpha )"),
                ExpandFlags::default(),
                &mut parser.context(),
            );
            assert_eq!(unparsed.len(), 0);
            let flags = ExpandFlags {
                cmdsubst: CmdsubstMode::Fail,
                ..ExpandFlags::default()
            };
            let words: Vec<WString> = Parser::expand_argument_list(
                L!("alpha (echo beta) gamma"),
                flags,
                &mut parser.context(),
            )
            .into_iter()
            .map(|c| c.completion)
            .collect();
            assert_eq!(words, [L!("alpha")]);
        }

        /// Verifies: REQ-SHELL-9. Technique: scenario. Oracle: specification.
        ///
        /// `doc_src/cmds/block.rst`: `block --local` holds back events until its block ends,
        /// after which they are delivered.
        #[test]
        fn local_event_block_holds_events_until_its_block_ends() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new().suppressing_stderr();
            let said = captured(
                &mut parser,
                L!(
                    "function aosh_b_blocked_seen --on-event aosh_b_blocked_ev\n\
                        set -ga aosh_b_blocked_count x\n\
                    end\n\
                    begin\n    block -l\n    emit aosh_b_blocked_ev\n\
                        echo (count $aosh_b_blocked_count)\nend\n\
                    emit aosh_b_blocked_ev\necho (count $aosh_b_blocked_count)\n\
                    functions -e aosh_b_blocked_seen\nset -e aosh_b_blocked_count\n"
                ),
            );
            assert_eq!(said, "0\n2\n");
            assert_eq!(parser.global_event_blocks, 0);
        }

        /// Verifies: REQ-SHELL-6. Technique: state-transition. Oracle: invariant.
        ///
        /// `eval_node` evaluates a statement or a job list alone.
        #[test]
        #[should_panic(expected = "eval_node runs a statement or a job list alone")]
        fn eval_node_of_a_pipeline_panics() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new();
            let ps = parse_source(WString::from("true"), ParseTreeFlags::default(), None)
                .expect("the source parses");
            let pipeline = ps.top_job_list().child_ref(|list| &list[0].job);
            parser.eval_node(&pipeline, &IoChain::new(), None, BlockType::Top);
        }
    }
}
