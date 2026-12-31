// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/parse_execution.rs`; the message catalogue's
//! look-up cut, English only; its node references held by the node's place in
//! its tree in place of a pointer, every top-level evaluation bounded, and its
//! tests added.
//!
//! The executor of the language: it walks a parsed script's syntax tree
//! (`ast`) and runs it -- block statements (`if`, `while`, `for`, `switch`,
//! `begin`, `function`), job lists with their `and`, `or` and `not`, and jobs,
//! whose processes it makes from their statements, arguments, variable
//! assignments and redirections before `exec` starts them (REQ-SHELL-9). A
//! module of its own between the parser, which makes the tree, and `exec`,
//! which starts processes; `parser` keeps the state it runs in.

use std::cell::RefCell;
use std::fmt;
use std::io::ErrorKind;
use std::rc::Rc;

use atomos_aosh_common::{ScopeGuard, escape, truncate_at_nul};
use atomos_aosh_widestring::WExt as _;
use libc::{EXIT_SUCCESS, STDERR_FILENO, STDOUT_FILENO, c_int};
use nix::errno::Errno;

use crate::{
    ast::{
        self, BlockStatementHeader, Castable, Cursor, Keyword as _, Leaf as _, Node, Statement,
        Token as _, unescape_keyword,
    },
    builtins::{
        self, Error, STATUS_CMD_ERROR, STATUS_CMD_OK, STATUS_CMD_UNKNOWN, STATUS_EXPAND_ERROR,
        STATUS_ILLEGAL_CMD, STATUS_INVALID_ARGS, STATUS_NOT_EXECUTABLE, STATUS_UNMATCHED_WILDCARD,
        builtin_exists,
    },
    common::{get_program_name, valid_func_name, valid_var_name},
    complete::CompletionList,
    env::{EnvMode, EnvStackSetResult, EnvVar, Environment as _, Statuses, handle_env_return},
    error_format,
    event::{self, Event},
    exec::exec_job,
    expand::{
        self, ExpandFlags, ExpandResultCode, expand_one, expand_string, expand_to_command_and_args,
    },
    flog::flog,
    function,
    io::{FdOutputStream, IoChain, IoStreams, OutputStream, StringOutputStream},
    job_group::JobGroup,
    operation_context::OperationContext,
    parse_constants::{
        CALL_STACK_LIMIT_EXCEEDED_MESSAGE, ERROR_TIME_BACKGROUND,
        FAILED_EXPANSION_VARIABLE_NAME_MESSAGE, ILLEGAL_FD_MESSAGE,
        INFINITE_FUNC_RECURSION_MESSAGE, ParseError, ParseErrorCode, ParseErrorList, ParseKeyword,
        ParseTokenType, StatementDecoration, parse_error_offset_source_start,
    },
    parse_tree::{NodeRef, ParsedSource, ParsedSourceRef},
    parse_util::{locate_cmdsubst_range, unescape_wildcards},
    parser::{
        Block, BlockData, BlockId, BlockType, LoopStatus, Parser, ParserEnvSetMode, ProfileItem,
    },
    parser_keywords::parser_keywords_is_subcommand,
    path::{path_as_implicit_cd, path_try_get_path},
    prelude::*,
    proc::{
        ConcreteAssignment, Job, JobControl, JobProperties, Process, ProcessType,
        get_job_control_mode, job_reap, no_exec,
    },
    reader::fish_is_unwinding_for_exit,
    redirection::{RedirectionMode, RedirectionSpec, RedirectionSpecList},
    signal::RawSignal,
    timer::push_timer,
    tokenizer::{PipeOrRedir, TokenType, variable_assignment_equals_pos},
    trace::{trace_if_enabled, trace_if_enabled_with_args},
    wildcard::wildcard_match,
};

/// An `EndExecutionReason` represents evaluation errors including wildcards which failed to match, syntax
/// errors, or other expansion errors. It also tracks when evaluation was skipped due to signal
/// cancellation. Note it does not track the exit status of commands.
#[derive(Debug, PartialEq)]
pub enum EndExecutionReason {
    /// Evaluation was successful.
    Ok,

    /// Evaluation was skipped due to control flow (break or return).
    ControlFlow,

    /// Evaluation was cancelled, e.g. because of a signal or exit.
    Cancelled,

    /// A parse error or failed expansion (but not an error exit status from a command).
    Error,
}

/// The state of one evaluation of a parsed script: the script, borrowed for the
/// lifetime of the nodes it runs, the signal that cancels it, and the
/// redirections of the block it runs in. `Parser::eval_node` makes one for each
/// node it evaluates. A node it keeps beyond its borrow is found by its place in
/// that script's tree as it is kept, by a walk that starts where the last one
/// stopped, so that the nodes it keeps in the order it runs them are each found
/// a few nodes on, and a node of another tree is refused there (`node_ref`), not
/// by the type of the borrow.
pub struct ExecutionContext<'tree> {
    // The parsed source and its AST, borrowed for the lifetime of the nodes executed.
    pstree: &'tree ParsedSourceRef,

    /// The walk that finds the places of the nodes the context keeps.
    cursor: RefCell<Cursor<'tree>>,

    // If set, one of our processes received a cancellation signal (INT or QUIT) so we are
    // unwinding.
    cancel_signal: Option<RawSignal>,

    /// The block IO chain.
    /// For example, in `begin; foo ; end < file.txt` this would have the 'file.txt' IO.
    block_io: IoChain,
}

/// The error of a variable name `bad_name` that `command` refuses, with
/// what a name may be.
#[must_use]
pub fn varname_error<'a>(command: &'a wstr, bad_name: &'a wstr) -> Error<'a> {
    error_format!(Error::INVALID_VARNAME, bad_name).cmd(command)
}

impl fmt::Debug for ExecutionContext<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExecutionContext")
            .field("cancel_signal", &self.cancel_signal)
            .finish_non_exhaustive()
    }
}

impl<'tree> ExecutionContext<'tree> {
    /// Construct a context in preparation for evaluating a node in a tree, with the given
    /// `block_io`. The execution context may access the parser and parent job group (if any)
    /// through the operation context.
    #[must_use]
    pub fn new(pstree: &'tree ParsedSourceRef, block_io: IoChain) -> Self {
        Self {
            pstree,
            cursor: RefCell::new(Cursor::new(&pstree.ast)),
            cancel_signal: None,
            block_io,
        }
    }

    /// Construct a context in preparation for evaluating `node`, with the given `block_io`:
    /// the nodes it keeps are sought from `node` on.
    #[must_use]
    pub fn at<NodeType: Node + Castable>(
        node: &'tree NodeRef<NodeType>,
        block_io: IoChain,
    ) -> Self {
        let pstree = node.parsed_source_ref();
        let start: &'tree NodeType = node;
        Self {
            pstree,
            cursor: RefCell::new(Cursor::at(&pstree.ast, start, node.place())),
            cancel_signal: None,
            block_io,
        }
    }

    fn pstree(&self) -> &'tree ParsedSource {
        self.pstree
    }

    /// The reference to `node`, a node of the tree this context runs, held beyond its borrow.
    ///
    /// # Panics
    ///
    /// If `node` is no node of that tree, which is the caller's error: the context runs the
    /// nodes of its own tree alone.
    fn node_ref<NodeType: Node + Castable>(&self, node: &NodeType) -> NodeRef<NodeType> {
        match self.cursor.borrow_mut().find(node) {
            Some(place) => NodeRef::at(self.pstree, place),
            None => panic!("an execution context runs the nodes of the tree it borrowed alone"),
        }
    }

    /// The signal one of this evaluation's jobs ended by, which cancels the rest of it, if any.
    #[must_use]
    pub fn cancel_signal(&self) -> Option<RawSignal> {
        self.cancel_signal
    }

    /// Start executing at the given node. Returns 0 if there was no error, 1 if there was an
    /// error.
    pub(crate) fn eval_statement(
        &mut self,
        ctx: &mut OperationContext<'_>,
        statement: &'tree ast::Statement,
        associated_block: Option<BlockId>,
    ) -> EndExecutionReason {
        // Note we only expect block-style statements here. No not statements.
        match &statement {
            Statement::Block(block) => self.run_block_statement(ctx, block, associated_block),
            Statement::Brace(brace_statement) => {
                self.run_begin_statement(ctx, &brace_statement.jobs)
            }
            Statement::If(ifstat) => self.run_if_statement(ctx, ifstat, associated_block),
            Statement::Switch(switchstat) => self.run_switch_statement(ctx, switchstat),
            Statement::Decorated(_) | Statement::Not(_) => unreachable!(
                "eval_statement is handed block statements alone, as Parser::eval_node's callers pass"
            ),
        }
    }

    /// Runs `job_list`, the body of the block `associated_block`, after refusing a function
    /// that calls itself first (REQ-SHELL-11) and calls nested too deep (REQ-SHELL-10).
    pub(crate) fn eval_job_list(
        &mut self,
        ctx: &mut OperationContext<'_>,
        job_list: &'tree ast::JobList,
        associated_block: BlockId,
    ) -> EndExecutionReason {
        // Check for infinite recursion: a function which immediately calls itself..
        let mut func_name = WString::new();
        if let Some(infinite_recursive_node) =
            self.infinite_recursive_statement_in_job_list(ctx, job_list, &mut func_name)
        {
            // We have an infinite recursion.
            return self.report_error(
                ctx,
                STATUS_CMD_ERROR,
                infinite_recursive_node,
                sprintf!(INFINITE_FUNC_RECURSION_MESSAGE, func_name),
            );
        }

        // Check for stack overflow in case of function calls (regular stack overflow) or string
        // substitution blocks, which can be recursively called with eval (fish-shell issue 9302).
        // Every top block that is no function's body is held to the evaluation depth too
        // (FISH_MAX_EVAL_DEPTH, 500 commands, 250 under `tsan`; REQ-SHELL-10, the coordinator's
        // ruling 2 (a) of 2026-12-29). Every top-level evaluation of text runs as one -- such as
        // an `eval`, a file `source` reads or the Shell loads, a script read from standard input,
        // a `-c` command, a command line, a key binding's command, an event handler's call,
        // `fish_command_not_found`, `fish_job_summary`, a builtin's `--help`, and a block run as a
        // process of a pipeline -- pushes no function, and was bounded by nothing but the thread's
        // stack, which fish 4.10.0 overflows when a script evaluates itself (measured on a build
        // VM, 2026-12-29). This departs from fish to end a crash any script can cause. A
        // function's body stays bounded by the function stack alone, as in fish.
        let parser = ctx.parser();
        let block_type = parser.block_with_id(associated_block).typ();
        let function_body = parser
            .block_enclosing(associated_block)
            .is_some_and(Block::is_function_call);
        if (block_type == BlockType::Top
            && (parser.function_stack_is_overflowing()
                || (!function_body && parser.is_eval_depth_exceeded())))
            || (block_type == BlockType::Subst && parser.is_eval_depth_exceeded())
        {
            return self.report_error(
                ctx,
                STATUS_CMD_ERROR,
                job_list,
                CALL_STACK_LIMIT_EXCEEDED_MESSAGE.to_owned(),
            );
        }
        self.run_job_list(ctx, job_list, Some(associated_block))
    }

    // Check to see if we should end execution.
    // Return the eval result to end with, or none() to continue on.
    // This will never return end_execution_reason_t::ok.
    fn check_end_execution(&self, ctx: &mut OperationContext<'_>) -> Option<EndExecutionReason> {
        // If one of our jobs ended with SIGINT, we stop execution.
        // Likewise if fish itself got a SIGINT, or if something ran exit, etc.
        if self.cancel_signal.is_some() || ctx.check_cancel() || fish_is_unwinding_for_exit() {
            return Some(EndExecutionReason::Cancelled);
        }
        let parser = ctx.parser();
        let ld = &parser.libdata();
        if ld.exit_current_script {
            return Some(EndExecutionReason::Cancelled);
        }
        if ld.returning {
            return Some(EndExecutionReason::ControlFlow);
        }
        if ld.loop_status != LoopStatus::Normals {
            return Some(EndExecutionReason::ControlFlow);
        }
        None
    }

    /// Reports `node` as the place of the error `text`, setting `$status` to `status`.
    fn report_error(
        &self,
        ctx: &mut OperationContext<'_>,
        status: c_int,
        node: &dyn ast::Node,
        text: WString,
    ) -> EndExecutionReason {
        let range = node.source_range();
        let error = ParseError {
            text,
            code: ParseErrorCode::Syntax,
            source_start: range.start(),
            source_length: range.length(),
        };
        self.report_errors(ctx, status, &vec![error])
    }

    fn report_errors(
        &self,
        ctx: &mut OperationContext<'_>,
        status: c_int,
        error_list: &ParseErrorList,
    ) -> EndExecutionReason {
        if !ctx.check_cancel() {
            if error_list.is_empty() {
                flog!(error, "Error reported but no error text found.");
            }

            // Get a backtrace.
            let backtrace_and_desc = ctx.parser().get_backtrace(&self.pstree().src, error_list);

            // Print it.
            if !ctx.parser().test_only_suppress_stderr() {
                eprintf!("%s", backtrace_and_desc);
            }

            // Mark status.
            ctx.parser().set_last_statuses(Statuses::just(status));
        }
        EndExecutionReason::Error
    }

    /// Command not found support.
    fn handle_command_not_found(
        &mut self,
        ctx: &mut OperationContext<'_>,
        cmd: &wstr,
        statement: &'tree ast::DecoratedStatement,
        error: std::io::Error,
    ) -> EndExecutionReason {
        // We couldn't find the specified command. This is a non-fatal error. We want to set the exit
        // status to 127, which is the standard number used by other shells like bash and zsh.

        if error.kind() != ErrorKind::NotFound {
            // TODO: We currently handle all errors here the same,
            // but this mainly applies to EACCES. We could also feasibly get:
            // ELOOP
            // ENAMETOOLONG
            if matches!(Errno::try_from(error), Ok(Errno::ENOTDIR)) {
                // If the original command did not include a "/", assume we found it via $PATH.
                let src = self.node_source(&statement.command);
                let text = if src.contains('/') {
                    sprintf!(
                        "Unknown command. A component of '%s' is not a directory.",
                        cmd
                    )
                } else {
                    sprintf!(
                        "Unknown command. A component of '%s' is not a directory. Check your $PATH.",
                        cmd
                    )
                };
                return self.report_error(ctx, STATUS_NOT_EXECUTABLE, &statement.command, text);
            }

            return self.report_error(
                ctx,
                STATUS_NOT_EXECUTABLE,
                &statement.command,
                sprintf!(
                    "Unknown command. '%s' exists but is not an executable file.",
                    cmd
                ),
            );
        }

        // Handle unrecognized commands with standard command not found handler that can make better
        // error messages.
        let mut event_args = vec![];
        {
            let args = Self::get_argument_nodes_no_redirs(&statement.args_or_redirs);
            let arg_result = self.expand_arguments_from_nodes(
                ctx,
                &args,
                &mut event_args,
                WildcardNoMatchBehaviour::Fail,
            );
            if arg_result != EndExecutionReason::Ok {
                return arg_result;
            }

            event_args.insert(0, cmd.to_owned());
        }

        let mut error = WString::new();

        // Redirect to stderr
        let mut io = IoChain::new();
        let mut list = RedirectionSpecList::new();
        list.push(RedirectionSpec::new(
            STDOUT_FILENO,
            RedirectionMode::Fd,
            L!("2").to_owned(),
        ));
        io.append_from_specs(&list, L!(""));

        let function_name = L!("fish_command_not_found");
        if function::exists(function_name, ctx.parser()) {
            let mut buffer = function_name.to_owned();
            for arg in &event_args {
                buffer.push(' ');
                buffer.push_utfstr(&escape(arg));
            }
            let parser = ctx.parser();
            let prev_statuses = parser.last_statuses();

            let event = Event::generic(function_name.to_owned());
            let b = parser.push_block(Block::event_block(event));
            parser.eval(&buffer, &io);
            parser.pop_block(b);
            parser.set_last_statuses(prev_statuses);
        } else {
            // If we have no handler, just print it as a normal error.
            error = L!("Unknown command:").to_owned();
            if !event_args.is_empty() {
                error.push(' ');
                error.push_utfstr(&escape(&event_args[0]));
            }
        }

        // Here we want to report an error (so it shows a backtrace).
        // If the handler printed text, that's already shown, so error will be empty.
        self.report_error(ctx, STATUS_CMD_UNKNOWN, &statement.command, error)
    }

    // Utilities.
    // Return the source for a node.
    fn node_source<'b>(&'b self, node: &dyn ast::Node) -> &'b wstr {
        node.source(&self.pstree().src)
    }

    // Return the source for a node as an owning WString.
    fn node_source_owned(&self, node: &dyn ast::Node) -> WString {
        self.node_source(node).to_owned()
    }

    fn infinite_recursive_statement_in_job_list<'a>(
        &self,
        ctx: &mut OperationContext<'_>,
        jobs: &'a ast::JobList,
        out_func_name: &mut WString,
    ) -> Option<&'a ast::DecoratedStatement> {
        // This is a bit fragile. It is a test to see if we are inside of function call, but
        // not inside a block in that function call. If, in the future, the rules for what
        // block scopes are pushed on function invocation changes, then this check will break.
        fn parent_fn_name<'ctx>(ctx: &'ctx mut OperationContext<'_>) -> Option<&'ctx wstr> {
            let parser = ctx.parser();
            match (parser.block_at_index(0), parser.block_at_index(1)) {
                (Some(current), Some(p)) if current.typ() == BlockType::Top => match p.data() {
                    Some(BlockData::Function { name, .. }) => Some(name),
                    _ => None,
                },
                _ => None, // Not within function call.
            }
        }

        // Get the function name of the immediate block.
        let forbidden_function_name = parent_fn_name;

        // Get the first job in the job list.
        let jc = &jobs.first()?;
        let job = &jc.job;

        // Helper to return if a statement is infinitely recursive in this function.
        let statement_recurses = |ctx: &mut OperationContext<'_>,
                                  stat: &'a ast::Statement|
         -> Option<Option<&'a ast::DecoratedStatement>> {
            // Ignore non-decorated statements like `if`, etc.
            let Statement::Decorated(dc) = &stat else {
                return Some(None);
            };

            // Ignore statements with decorations like 'builtin' or 'command', since those
            // are not infinite recursion. In particular that is what enables 'wrapper functions'.
            if dc.decoration() != StatementDecoration::None {
                return Some(None);
            }

            // Check the command.
            let mut cmd = self.node_source_owned(&dc.command);
            let forbidden = !cmd.is_empty()
                && expand_one(
                    &mut cmd,
                    ExpandFlags {
                        cmdsubst: expand::CmdsubstMode::Fail,
                        skip_variables: true,
                        ..Default::default()
                    },
                    ctx,
                    None,
                )
                && cmd == forbidden_function_name(ctx)?;
            if forbidden {
                Some(Some(dc))
            } else {
                Some(None)
            }
        };

        // Check main statement.
        let infinite_recursive_statement = statement_recurses(ctx, &jc.job.statement)?
            // Check piped remainder.
            .or_else(|| {
                for c in &job.continuation {
                    let s = statement_recurses(ctx, &c.statement)?;
                    if s.is_some() {
                        return s;
                    }
                }
                None
            });

        if infinite_recursive_statement.is_some() {
            forbidden_function_name(ctx)?.clone_into(out_func_name);
        }

        // may be none
        infinite_recursive_statement
    }

    fn report_wildcard_error(
        &self,
        ctx: &mut OperationContext<'_>,
        node: &dyn ast::Node,
    ) -> EndExecutionReason {
        self.report_error(
            ctx,
            STATUS_UNMATCHED_WILDCARD,
            node,
            sprintf!(
                crate::parse_constants::WILDCARD_MESSAGE,
                self.node_source(node)
            ),
        )
    }

    // Expand a command which may contain variables, producing an expand command and possibly
    // arguments. Prints an error message on error.
    fn expand_command(
        &mut self,
        ctx: &mut OperationContext<'_>,
        statement: &'tree ast::DecoratedStatement,
        out_cmd: &mut WString,
        out_args: &mut Vec<WString>,
    ) -> EndExecutionReason {
        // Here we're expanding a command, for example $HOME/bin/stuff or $randomthing. The first
        // completion becomes the command itself, everything after becomes arguments. Command
        // substitutions with the `$()` form can produce the command and its arguments.
        let mut errors = ParseErrorList::new();

        // Get the unexpanded command string. We expect to always get it here.
        let unexp_cmd = self.node_source(&statement.command);
        let pos_of_command_token = statement.command.source_range().start();

        // Expand the string to produce completions, and report errors.
        let expansion = expand_to_command_and_args(
            unexp_cmd,
            ctx,
            out_cmd,
            Some(out_args),
            Some(&mut errors),
            /*skip_cmdsubs=*/ false,
            /*skip_wildcards=*/ false,
        );
        match expansion.result {
            ExpandResultCode::Error | ExpandResultCode::Overflow => {
                // fish-shell issue 5812 - the expansions were done on the command token,
                // excluding prefixes such as " " or "if ".
                // This means that the error positions are relative to the beginning
                // of the token; we need to make them relative to the original source.
                parse_error_offset_source_start(&mut errors, pos_of_command_token);
                return self.report_errors(ctx, STATUS_ILLEGAL_CMD, &errors);
            }
            ExpandResultCode::WildcardNoMatch => {
                return self.report_wildcard_error(ctx, statement);
            }
            ExpandResultCode::Cancel => {
                return EndExecutionReason::Cancelled;
            }
            ExpandResultCode::Ok => {}
        }

        // Complain if the resulting expansion was empty, or expanded to an empty string.
        // For no-exec it's okay, as we can't really perform the expansion.
        if out_cmd.is_empty() && !no_exec() {
            return self.report_error(
                ctx,
                STATUS_ILLEGAL_CMD,
                &statement.command,
                L!("The expanded command was empty.").to_owned(),
            );
        }
        // Complain if we've expanded to a subcommand keyword like "command" or "if",
        // because these will call the corresponding *builtin*,
        // which won't be doing what the user asks for
        //
        // (skipping in no-exec because we don't have the actual variable value)
        if !no_exec()
            && &unescape_keyword(TokenType::String, unexp_cmd) != out_cmd
            && parser_keywords_is_subcommand(out_cmd)
        {
            return self.report_error(
                ctx,
                STATUS_ILLEGAL_CMD,
                &statement.command,
                L!("The expanded command is a keyword.").to_owned(),
            );
        }
        EndExecutionReason::Ok
    }

    /// Indicates whether a job is a simple block (one block, no redirections).
    fn job_is_simple_block(job: &ast::JobPipeline) -> bool {
        // Must be no pipes.
        if !job.continuation.is_empty() {
            return false;
        }

        // Helper to check if an argument_or_redirection_list_t has no redirections.
        let no_redirs = |list: &ast::ArgumentOrRedirectionList| {
            !list.iter().any(ast::ArgumentOrRedirection::is_redirection)
        };

        // Check if we're a block statement with redirections.
        match &job.statement {
            Statement::Block(stmt) => no_redirs(&stmt.args_or_redirs),
            Statement::Brace(stmt) => no_redirs(&stmt.args_or_redirs),
            Statement::Switch(stmt) => no_redirs(&stmt.args_or_redirs),
            Statement::If(stmt) => no_redirs(&stmt.args_or_redirs),
            Statement::Not(_) | Statement::Decorated(_) => {
                // not block statements
                false
            }
        }
    }

    fn resolve_function(cmd: &wstr, parser: &mut Parser) -> Option<ProcessType> {
        if !valid_func_name(cmd) {
            return None;
        }
        let props = function::get_props_autoload(cmd, parser)?;
        Some(ProcessType::Function { props: Some(props) })
    }

    fn process_type_for_command(
        ctx: &mut OperationContext<'_>,
        statement: &'tree ast::DecoratedStatement,
        cmd: &wstr,
    ) -> ProcessType {
        // Determine the process type, which depends on the statement decoration (command, builtin,
        // etc).
        match statement.decoration() {
            StatementDecoration::Exec => ProcessType::Exec,
            StatementDecoration::Command => ProcessType::External,
            StatementDecoration::Builtin => ProcessType::Builtin,
            StatementDecoration::None => {
                if function::exists(cmd, ctx.parser()) {
                    ProcessType::Function { props: None }
                } else if builtin_exists(cmd) {
                    ProcessType::Builtin
                } else {
                    ProcessType::External
                }
            }
        }
    }

    fn apply_variable_assignments(
        &mut self,
        ctx: &mut OperationContext<'_>,
        mut proc: Option<&mut Process>,
        variable_assignment_list: &'tree ast::VariableAssignmentList,
        block: &mut Option<BlockId>,
    ) -> EndExecutionReason {
        if variable_assignment_list.is_empty() {
            return EndExecutionReason::Ok;
        }
        *block = Some(ctx.parser().push_block(Block::variable_assignment_block()));
        for variable_assignment in variable_assignment_list {
            let source = self.node_source(variable_assignment);
            let Some(equals_pos) = variable_assignment_equals_pos(source) else {
                unreachable!("the parser makes a variable assignment only of a word with an '='")
            };
            let variable_name = &source[..equals_pos];
            let expression = &source[equals_pos + 1..];
            let mut expression_expanded = vec![];
            let mut errors = ParseErrorList::new();
            // TODO this is mostly copied from expand_arguments_from_nodes, maybe extract to function
            let expand_ret = expand_string(
                expression.to_owned(),
                &mut expression_expanded,
                ExpandFlags::default(),
                ctx,
                Some(&mut errors),
            );
            parse_error_offset_source_start(
                &mut errors,
                variable_assignment.source_range().start() + equals_pos + 1,
            );
            match expand_ret.result {
                ExpandResultCode::Error|ExpandResultCode::Overflow => {
                    return self.report_errors(ctx, expand_ret.status, &errors);
                }
                ExpandResultCode::Cancel => {
                    return EndExecutionReason::Cancelled;
                }
                ExpandResultCode::WildcardNoMatch // nullglob (equivalent to set)
                    | ExpandResultCode::Ok => {}
            }
            let vals: Vec<_> = expression_expanded
                .into_iter()
                .map(|comp| comp.completion)
                .collect();
            if let Some(proc) = &mut proc {
                proc.variable_assignments.push(ConcreteAssignment::new(
                    variable_name.to_owned(),
                    vals.clone(),
                ));
            }
            let set_result = ctx.parser().set_var_and_fire(
                variable_name,
                ParserEnvSetMode::new(EnvMode::LOCAL_EXPORTED),
                vals,
            );
            // TODO Do we really want to create `IoStreams` here?
            let mut outs = OutputStream::Fd(FdOutputStream::new(STDOUT_FILENO));
            let mut errs = OutputStream::Fd(FdOutputStream::new(STDERR_FILENO));
            let mut streams = IoStreams::new(&mut outs, &mut errs, &self.block_io);
            handle_env_return(set_result, get_program_name(), variable_name, &mut streams);
            if set_result != EnvStackSetResult::Ok {
                return EndExecutionReason::Error;
            }
        }
        EndExecutionReason::Ok
    }

    // These create process_t structures from statements.
    fn populate_job_process(
        &mut self,
        ctx: &mut OperationContext<'_>,
        job: &mut Job,
        proc: &mut Process,
        statement: &'tree ast::Statement,
        variable_assignments: &'tree ast::VariableAssignmentList,
    ) -> EndExecutionReason {
        let mut block = None;
        let result =
            self.apply_variable_assignments(ctx, Some(proc), variable_assignments, &mut block);
        let ctx = &mut **ScopeGuard::new(ctx, |ctx| {
            if let Some(block) = block {
                ctx.parser().pop_block(block);
            }
        });
        if result != EndExecutionReason::Ok {
            return result;
        }

        match &statement {
            Statement::Not(not_statement) => {
                self.populate_not_process(ctx, job, proc, not_statement)
            }
            Statement::Block(_) | Statement::Brace(_) | Statement::If(_) | Statement::Switch(_) => {
                self.populate_block_process(ctx, proc, statement)
            }
            Statement::Decorated(decorated_statement) => {
                self.populate_plain_process(ctx, proc, decorated_statement)
            }
        }
    }

    fn populate_not_process(
        &mut self,
        ctx: &mut OperationContext<'_>,
        job: &mut Job,
        proc: &mut Process,
        not_statement: &'tree ast::NotStatement,
    ) -> EndExecutionReason {
        {
            let mut flags = job.flags_mut();
            flags.negate = !flags.negate;
        }
        self.populate_job_process(
            ctx,
            job,
            proc,
            &not_statement.contents,
            &not_statement.variables,
        )
    }

    /// Creates a 'normal' (non-block) process.
    fn populate_plain_process(
        &mut self,
        ctx: &mut OperationContext<'_>,
        proc: &mut Process,
        statement: &'tree ast::DecoratedStatement,
    ) -> EndExecutionReason {
        // We may decide that a command should be an implicit cd.
        let mut use_implicit_cd = false;

        // Get the command and any arguments due to expanding the command.
        let mut cmd = WString::new();
        let mut args_from_cmd_expansion = vec![];
        let ret = self.expand_command(ctx, statement, &mut cmd, &mut args_from_cmd_expansion);
        if ret != EndExecutionReason::Ok {
            return ret;
        }

        // For no-exec, having an empty command is okay. We can't do anything more with it tho.
        if no_exec() {
            return EndExecutionReason::Ok;
        }

        assert!(
            !cmd.is_empty(),
            "expand_command should not produce an empty command",
        );

        // Determine the process type.
        let mut process_type = Self::process_type_for_command(ctx, statement, &cmd);
        let external_cmd = if matches!(process_type, ProcessType::External | ProcessType::Exec) {
            let parser = ctx.parser();
            // Determine the actual command. This may be an implicit cd.
            let external_cmd = path_try_get_path(&cmd, parser.vars());
            match external_cmd.error {
                None => external_cmd.path,
                Some(error) => {
                    // If the specified command does not exist, and is undecorated, try using an implicit cd.
                    if statement.decoration() == StatementDecoration::None {
                        // Implicit cd requires an empty argument and redirection list.
                        if statement.args_or_redirs.is_empty() {
                            // Ok, no arguments or redirections; check to see if the command is a directory.
                            use_implicit_cd = path_as_implicit_cd(
                                &cmd,
                                &parser.vars().get_pwd_slash(),
                                parser.vars(),
                            )
                            .is_some();
                        }
                    }

                    if !use_implicit_cd {
                        return self.handle_command_not_found(
                            ctx,
                            if external_cmd.path.is_empty() {
                                &cmd
                            } else {
                                &external_cmd.path
                            },
                            statement,
                            std::io::Error::from(error),
                        );
                    }
                    WString::new()
                }
            }
        } else {
            WString::new()
        };

        // Produce the full argument list and the set of IO redirections.
        let mut cmd_args = vec![];
        let mut redirections = RedirectionSpecList::new();
        if use_implicit_cd {
            // Implicit cd is simple.
            cmd_args = vec![L!("cd").to_owned(), L!("--").to_owned(), cmd];

            // If we have defined a wrapper around cd, use it, otherwise use the cd builtin.
            process_type = if function::exists(L!("cd"), ctx.parser()) {
                ProcessType::Function { props: None }
            } else {
                ProcessType::Builtin
            };
        } else {
            // Not implicit cd.
            let glob_behaviour = if [L!("set"), L!("count"), L!("path")].contains(&&cmd[..]) {
                WildcardNoMatchBehaviour::Allow
            } else {
                WildcardNoMatchBehaviour::Fail
            };
            // Form the list of arguments. The command is the first argument, followed by any arguments
            // from expanding the command, followed by the argument nodes themselves. E.g. if the
            // command is '$gco foo' and $gco is git checkout.
            cmd_args.push(cmd);
            cmd_args.extend_from_slice(&args_from_cmd_expansion);
            let arg_nodes = Self::get_argument_nodes_no_redirs(&statement.args_or_redirs);
            let arg_result =
                self.expand_arguments_from_nodes(ctx, &arg_nodes, &mut cmd_args, glob_behaviour);
            if arg_result != EndExecutionReason::Ok {
                return arg_result;
            }

            // The set of IO redirections that we construct for the process.
            let reason =
                self.determine_redirections(ctx, &statement.args_or_redirs, &mut redirections);
            if reason != EndExecutionReason::Ok {
                return reason;
            }
        }

        // Populate the process.
        if let ProcessType::Function { props } = &mut process_type {
            let Some(ProcessType::Function {
                props: resolved_props,
            }) = Self::resolve_function(&cmd_args[0], ctx.parser())
            else {
                flog!(error, sprintf!("Unknown function '%s'", &cmd_args[0]));
                return EndExecutionReason::Error;
            };
            *props = resolved_props;
        }
        proc.typ = process_type;
        proc.argv = cmd_args;
        proc.proc_redirection_specs = redirections;
        proc.actual_cmd = external_cmd;
        EndExecutionReason::Ok
    }

    fn populate_block_process(
        &mut self,
        ctx: &mut OperationContext<'_>,
        proc: &mut Process,
        statement: &'tree ast::Statement,
    ) -> EndExecutionReason {
        // We handle block statements by creating ProcessType::block_node, that will bounce back to
        // us when it's time to execute them.
        // Get the argument or redirections list.
        // TODO: args_or_redirs should be available without resolving the statement type.
        let args_or_redirs = match statement {
            Statement::Block(block_statement) => &block_statement.args_or_redirs,
            Statement::Brace(brace_statement) => &brace_statement.args_or_redirs,
            Statement::If(if_statement) => &if_statement.args_or_redirs,
            Statement::Switch(switch_statement) => &switch_statement.args_or_redirs,
            Statement::Not(_) | Statement::Decorated(_) => {
                unreachable!("populate_job_process hands block statements alone to this function")
            }
        };

        let mut redirections = RedirectionSpecList::new();
        let reason = self.determine_redirections(ctx, args_or_redirs, &mut redirections);
        if reason == EndExecutionReason::Ok {
            proc.typ = ProcessType::BlockNode(self.node_ref(statement));
            proc.proc_redirection_specs = redirections;
        }
        reason
    }

    // These encapsulate the actual logic of various (block) statements.
    fn run_block_statement(
        &mut self,
        ctx: &mut OperationContext<'_>,
        statement: &'tree ast::BlockStatement,
        associated_block: Option<BlockId>,
    ) -> EndExecutionReason {
        let bh = &statement.header;
        let contents = &statement.jobs;
        match bh {
            BlockStatementHeader::For(fh) => self.run_for_statement(ctx, fh, contents),
            BlockStatementHeader::While(wh) => {
                self.run_while_statement(ctx, wh, contents, associated_block)
            }
            BlockStatementHeader::Function(fh) => self.run_function_statement(ctx, statement, fh),
            BlockStatementHeader::Begin(_bh) => self.run_begin_statement(ctx, contents),
        }
    }

    fn run_for_statement(
        &mut self,
        ctx: &mut OperationContext<'_>,
        header: &'tree ast::ForHeader,
        block_contents: &'tree ast::JobList,
    ) -> EndExecutionReason {
        // Get the variable name: `for var_name in ...`. We expand the variable name. It better result
        // in just one.
        let mut for_var_name = self.node_source_owned(&header.var_name);
        if !expand_one(&mut for_var_name, ExpandFlags::default(), ctx, None) {
            return self.report_error(
                ctx,
                STATUS_EXPAND_ERROR,
                &header.var_name,
                sprintf!(FAILED_EXPANSION_VARIABLE_NAME_MESSAGE, for_var_name),
            );
        }

        if !valid_var_name(&for_var_name) {
            return self.report_error(
                ctx,
                STATUS_INVALID_ARGS,
                &header.var_name,
                sprintf!("%s", &varname_error(L!("for"), &for_var_name).said()),
            );
        }

        // Get the contents to iterate over.
        let mut arguments = vec![];
        let arg_nodes = Self::get_argument_nodes(&header.args);
        let ret = self.expand_arguments_from_nodes(
            ctx,
            &arg_nodes,
            &mut arguments,
            WildcardNoMatchBehaviour::Allow,
        );
        if ret != EndExecutionReason::Ok {
            return ret;
        }
        let var = ctx.parser().vars().get(&for_var_name);
        if EnvVar::flags_for(&for_var_name).read_only {
            return self.report_error(
                ctx,
                STATUS_INVALID_ARGS,
                &header.var_name,
                sprintf!(
                    "%s: %s: cannot overwrite read-only variable",
                    "for",
                    for_var_name
                ),
            );
        }

        let retval = ctx.parser().set_var(
            &for_var_name,
            ParserEnvSetMode::user(EnvMode::LOCAL),
            var.map_or(vec![], |var| var.as_list().to_owned()),
        );
        assert_eq!(retval, EnvStackSetResult::Ok);

        trace_if_enabled_with_args(ctx.parser(), L!("for"), &arguments);

        // We fire the same event over and over again, just construct it once.
        let evt = Event::variable_set(for_var_name.clone());

        // Now drive the for loop.
        let mut ret = EndExecutionReason::Ok;
        for val in arguments {
            if let Some(reason) = self.check_end_execution(ctx) {
                ret = reason;
                break;
            }

            let retval = ctx.parser().set_var(
                &for_var_name,
                ParserEnvSetMode::user(EnvMode::default()),
                vec![val],
            );
            assert_eq!(
                retval,
                EnvStackSetResult::Ok,
                "for loop variable should have been successfully set"
            );
            event::fire(ctx.parser(), evt.clone());

            ctx.parser().libdata_mut().loop_status = LoopStatus::Normals;

            // Push and pop the block again and again to clear variables
            let fb = ctx.parser().push_block(Block::for_block());
            self.run_job_list(ctx, block_contents, Some(fb));
            ctx.parser().pop_block(fb);

            if self.check_end_execution(ctx) == Some(EndExecutionReason::ControlFlow) {
                // Handle break or continue.
                let do_break = ctx.parser().libdata().loop_status == LoopStatus::Breaks;
                ctx.parser().libdata_mut().loop_status = LoopStatus::Normals;
                if do_break {
                    break;
                }
            }
        }

        trace_if_enabled(ctx.parser(), L!("end for"));
        ret
    }

    fn run_if_statement(
        &mut self,
        ctx: &mut OperationContext<'_>,
        statement: &'tree ast::IfStatement,
        associated_block: Option<BlockId>,
    ) -> EndExecutionReason {
        let mut result = EndExecutionReason::Ok;

        // We have a sequence of if clauses, with a final else, resulting in a single job list that we
        // execute.
        let mut job_list_to_execute = None;
        let mut if_clause = &statement.if_clause;

        // Index of the *next* elseif_clause to test.
        let elseif_clauses = &statement.elseif_clauses;
        let mut next_elseif_index = 0;

        // We start with the 'if'.
        trace_if_enabled(ctx.parser(), L!("if"));

        loop {
            if let Some(ret) = self.check_end_execution(ctx) {
                result = ret;
                break;
            }

            // An if condition has a job and a "tail" of andor jobs, e.g. "foo ; and bar; or baz".
            // Check the condition and the tail. We treat end_execution_reason_t::error here as failure,
            // in accordance with historic behavior.
            let mut cond_ret =
                self.run_job_conjunction(ctx, &if_clause.condition, associated_block);
            if cond_ret == EndExecutionReason::Ok {
                cond_ret = self.run_andor_job_list(ctx, &if_clause.andor_tail, associated_block);
            }
            let take_branch =
                cond_ret == EndExecutionReason::Ok && ctx.parser().last_status() == EXIT_SUCCESS;

            if take_branch {
                // Condition succeeded.
                job_list_to_execute = Some(&if_clause.body);
                break;
            }

            // See if we have an elseif.
            next_elseif_index += 1;
            if let Some(elseif_clause) = elseif_clauses.get(next_elseif_index - 1) {
                trace_if_enabled(ctx.parser(), L!("else if"));
                if_clause = &elseif_clause.if_clause;
            } else {
                break;
            }
        }

        if job_list_to_execute.is_none() {
            // our ifs and elseifs failed.
            // Check our else body.
            if let Some(else_clause) = statement.else_clause.as_ref() {
                trace_if_enabled(ctx.parser(), L!("else"));
                job_list_to_execute = Some(&else_clause.body);
            }
        }

        match job_list_to_execute {
            None => {
                // 'if' condition failed, no else clause, return 0, we're done.
                // No job list means no successful conditions, so return 0 (fish-shell issue 1443).
                ctx.parser()
                    .set_last_statuses(Statuses::just(STATUS_CMD_OK));
            }
            Some(job_list_to_execute) => {
                // Execute the job list we got.
                let ib = ctx.parser().push_block(Block::if_block());
                self.run_job_list(ctx, job_list_to_execute, Some(ib));
                if let Some(ret) = self.check_end_execution(ctx) {
                    result = ret;
                }
                ctx.parser().pop_block(ib);
            }
        }
        trace_if_enabled(ctx.parser(), L!("end if"));

        // It's possible there's a last-minute cancellation (fish-shell issue 1297).
        if let Some(ret) = self.check_end_execution(ctx) {
            result = ret;
        }

        // Otherwise, take the exit status of the job list. Reversal of fish-shell issue 1061.
        result
    }

    fn run_switch_statement(
        &mut self,
        ctx: &mut OperationContext<'_>,
        statement: &'tree ast::SwitchStatement,
    ) -> EndExecutionReason {
        // Get the switch variable.
        let switch_value = self.node_source_owned(&statement.argument);

        // Expand it. We need to offset any errors by the position of the string.
        let mut expansions = vec![];
        let mut errors = ParseErrorList::new();
        let expand_ret = expand_string(
            switch_value,
            &mut expansions,
            ExpandFlags::default(),
            ctx,
            Some(&mut errors),
        );
        parse_error_offset_source_start(&mut errors, statement.argument.source_range().start());

        match expand_ret.result {
            ExpandResultCode::Error | ExpandResultCode::Overflow => {
                return self.report_errors(ctx, expand_ret.status, &errors);
            }
            ExpandResultCode::Cancel => {
                return EndExecutionReason::Cancelled;
            }
            ExpandResultCode::WildcardNoMatch => {
                return self.report_wildcard_error(ctx, &statement.argument);
            }
            ExpandResultCode::Ok => {
                if expansions.len() > 1 {
                    let mut error = sprintf!(
                        "switch: Expected at most one argument, got %u",
                        expansions.len()
                    );
                    error.push('\n');
                    return self.report_error(ctx, STATUS_INVALID_ARGS, &statement.argument, error);
                }
            }
        }

        // If we expanded to nothing, match the empty string.
        assert!(expansions.len() <= 1, "Should have at most one expansion");
        let switch_value_expanded = expansions
            .pop()
            .map_or_else(WString::new, |expansion| expansion.completion);

        let mut result = EndExecutionReason::Ok;

        trace_if_enabled_with_args(ctx.parser(), L!("switch"), &[&switch_value_expanded]);
        let sb = ctx.parser().push_block(Block::switch_block());

        // Expand case statements.
        let mut matching_case_item = None;
        for case_item in &statement.cases {
            if let Some(ret) = self.check_end_execution(ctx) {
                result = ret;
                break;
            }

            // Expand arguments. A case item list may have a wildcard that fails to expand to
            // anything. We also report case errors, but don't stop execution; i.e. a case item that
            // contains an unexpandable process will report and then fail to match.
            let arg_nodes = Self::get_argument_nodes(&case_item.arguments);
            let mut case_args = vec![];
            let case_result = self.expand_arguments_from_nodes(
                ctx,
                &arg_nodes,
                &mut case_args,
                WildcardNoMatchBehaviour::Fail,
            );
            if case_result == EndExecutionReason::Ok {
                for arg in case_args {
                    // Unescape wildcards so they can be expanded again.
                    let unescaped_arg = unescape_wildcards(&arg);
                    if wildcard_match(&switch_value_expanded, &unescaped_arg, false) {
                        // If this matched, we're done.
                        matching_case_item = Some(case_item);
                        break;
                    }
                }
            }
            if matching_case_item.is_some() {
                break;
            }
        }

        if let Some(case_item) = matching_case_item {
            // Success, evaluate the job list.
            assert_eq!(result, EndExecutionReason::Ok, "Expected success");
            result = self.run_job_list(ctx, &case_item.body, Some(sb));
        }

        ctx.parser().pop_block(sb);
        trace_if_enabled(ctx.parser(), L!("end switch"));
        result
    }

    fn run_while_statement(
        &mut self,
        ctx: &mut OperationContext<'_>,
        header: &'tree ast::WhileHeader,
        contents: &'tree ast::JobList,
        associated_block: Option<BlockId>,
    ) -> EndExecutionReason {
        let mut ret = EndExecutionReason::Ok;

        // "The exit status of the while loop shall be the exit status of the last compound-list-2
        // executed, or zero if none was executed."
        // Here are more detailed requirements:
        // - If we execute the loop body zero times, or the loop body is empty, the status is success.
        // - An empty loop body is treated as true, both in the loop condition and after loop exit.
        // - The exit status of the last command is visible in the loop condition. (i.e. do not set the
        // exit status to true BEFORE executing the loop condition).
        // We achieve this by restoring the status if the loop condition fails, plus a special
        // affordance for the first condition.
        let mut first_cond_check = true;

        trace_if_enabled(ctx.parser(), L!("while"));

        // Run while the condition is true.
        loop {
            // Save off the exit status if it came from the loop body. We'll restore it if the condition
            // is false.
            let cond_saved_status = if first_cond_check {
                Statuses::just(EXIT_SUCCESS)
            } else {
                ctx.parser().last_statuses()
            };
            first_cond_check = false;

            // Check the condition.
            let mut cond_ret = self.run_job_conjunction(ctx, &header.condition, associated_block);
            if cond_ret == EndExecutionReason::Ok {
                cond_ret = self.run_andor_job_list(ctx, &header.andor_tail, associated_block);
            }

            // If the loop condition failed to execute, then exit the loop without modifying the exit
            // status. If the loop condition executed with a failure status, restore the status and then
            // exit the loop.
            if cond_ret != EndExecutionReason::Ok {
                break;
            } else if ctx.parser().last_status() != EXIT_SUCCESS {
                ctx.parser().set_last_statuses(cond_saved_status);
                break;
            }

            // Check cancellation.
            if let Some(reason) = self.check_end_execution(ctx) {
                ret = reason;
                break;
            }

            // Push a while block and then check its cancellation reason.
            ctx.parser().libdata_mut().loop_status = LoopStatus::Normals;

            let wb = ctx.parser().push_block(Block::while_block());
            self.run_job_list(ctx, contents, Some(wb));
            let cancel_reason = self.check_end_execution(ctx);
            ctx.parser().pop_block(wb);

            if cancel_reason == Some(EndExecutionReason::ControlFlow) {
                // Handle break or continue.
                let do_break = ctx.parser().libdata().loop_status == LoopStatus::Breaks;
                ctx.parser().libdata_mut().loop_status = LoopStatus::Normals;
                if do_break {
                    break;
                }
                continue;
            }

            // no_exec means that fish was invoked with -n or --no-execute. If set, we allow the loop to
            // not-execute once so its contents can be checked, and then break.
            if no_exec() {
                break;
            }
        }
        trace_if_enabled(ctx.parser(), L!("end while"));
        ret
    }

    // Define a function.
    fn run_function_statement(
        &mut self,
        ctx: &mut OperationContext<'_>,
        statement: &'tree ast::BlockStatement,
        header: &'tree ast::FunctionHeader,
    ) -> EndExecutionReason {
        // Get arguments.
        let mut arguments = vec![];
        let mut arg_nodes = Self::get_argument_nodes(&header.args);
        arg_nodes.insert(0, &header.first_arg);
        let result = self.expand_arguments_from_nodes(
            ctx,
            &arg_nodes,
            &mut arguments,
            WildcardNoMatchBehaviour::Fail,
        );

        if result != EndExecutionReason::Ok {
            return result;
        }

        trace_if_enabled_with_args(ctx.parser(), L!("function"), &arguments);
        let mut outs = OutputStream::Null;
        let mut errs = OutputStream::String(StringOutputStream::new());
        let io_chain = IoChain::new();
        let mut streams = IoStreams::new(&mut outs, &mut errs, &io_chain);
        let mut shim_arguments: Vec<&wstr> = arguments
            .iter()
            .map(|s| truncate_at_nul(s.as_ref()))
            .collect();
        let status_code = builtins::function::function(
            ctx.parser(),
            &mut streams,
            &mut shim_arguments,
            self.node_ref(statement),
        )
        .err()
        .unwrap_or(STATUS_CMD_OK);

        ctx.parser().libdata_mut().status_count += 1;
        ctx.parser().set_last_statuses(Statuses::just(status_code));

        let errtext = errs.contents();
        if !errtext.is_empty() {
            self.report_error(ctx, status_code, header, errtext.to_owned());
        }
        result
    }

    fn run_begin_statement(
        &mut self,
        ctx: &mut OperationContext<'_>,
        contents: &'tree ast::JobList,
    ) -> EndExecutionReason {
        // Basic begin/end block. Push a scope block, run jobs, pop it
        trace_if_enabled(ctx.parser(), L!("begin"));
        let sb = ctx
            .parser()
            .push_block(Block::scope_block(BlockType::Begin));
        let ret = self.run_job_list(ctx, contents, Some(sb));
        ctx.parser().pop_block(sb);
        trace_if_enabled(ctx.parser(), L!("end begin"));
        ret
    }

    fn get_argument_nodes(args: &'tree ast::ArgumentList) -> AstArgsList<'tree> {
        let mut result = AstArgsList::new();
        for arg in args {
            result.push(arg);
        }
        result
    }

    fn get_argument_nodes_no_redirs(
        args: &'tree ast::ArgumentOrRedirectionList,
    ) -> AstArgsList<'tree> {
        let mut result = AstArgsList::new();
        for arg in args {
            if arg.is_argument() {
                result.push(arg.argument());
            }
        }
        result
    }

    fn expand_arguments_from_nodes(
        &mut self,
        ctx: &mut OperationContext<'_>,
        argument_nodes: &AstArgsList<'_>,
        out_arguments: &mut Vec<WString>,
        glob_behaviour: WildcardNoMatchBehaviour,
    ) -> EndExecutionReason {
        // Get all argument nodes underneath the statement. We guess we'll have that many arguments (but
        // may have more or fewer, if there are wildcards involved).
        out_arguments.reserve(argument_nodes.len());
        for &arg_node in argument_nodes {
            // Expect all arguments to have source.
            assert!(arg_node.has_source(), "Argument should have source");

            // Expand this string.
            let mut errors = ParseErrorList::new();
            let mut arg_expanded = CompletionList::new();
            let expand_ret = expand_string(
                self.node_source_owned(arg_node),
                &mut arg_expanded,
                ExpandFlags::default(),
                ctx,
                Some(&mut errors),
            );
            parse_error_offset_source_start(&mut errors, arg_node.source_range().start());
            match expand_ret.result {
                ExpandResultCode::Error | ExpandResultCode::Overflow => {
                    return self.report_errors(ctx, expand_ret.status, &errors);
                }
                ExpandResultCode::Cancel => {
                    return EndExecutionReason::Cancelled;
                }
                ExpandResultCode::WildcardNoMatch => {
                    if glob_behaviour == WildcardNoMatchBehaviour::Fail {
                        // For no_exec, ignore the error - this might work at runtime.
                        if no_exec() {
                            return EndExecutionReason::Ok;
                        }
                        // Report the unmatched wildcard error and stop processing.
                        return self.report_wildcard_error(ctx, arg_node);
                    }
                }
                ExpandResultCode::Ok => {}
            }

            // Now copy over any expanded arguments.
            if let Some(additional) =
                (out_arguments.len() + arg_expanded.len()).checked_sub(out_arguments.capacity())
            {
                out_arguments.reserve(additional);
            }
            for new_arg in arg_expanded {
                out_arguments.push(new_arg.completion);
            }
        }

        // We may have received a cancellation during this expansion.
        if let Some(ret) = self.check_end_execution(ctx) {
            return ret;
        }

        EndExecutionReason::Ok
    }

    // Determines the list of redirections for a node.
    fn determine_redirections(
        &self,
        ctx: &mut OperationContext<'_>,
        list: &'tree ast::ArgumentOrRedirectionList,
        out_redirections: &mut RedirectionSpecList,
    ) -> EndExecutionReason {
        // Get all redirection nodes underneath the statement.
        for arg_or_redir in list {
            if !arg_or_redir.is_redirection() {
                continue;
            }
            let redir_node = arg_or_redir.redirection();

            let oper = match PipeOrRedir::try_from(self.node_source(&redir_node.oper)) {
                Ok(oper) if oper.is_valid() => oper,
                _ => {
                    // TODO: figure out if this can ever happen. If so, improve this error message.
                    return self.report_error(
                        ctx,
                        STATUS_INVALID_ARGS,
                        redir_node,
                        sprintf!("Invalid redirection: %s", self.node_source(redir_node)),
                    );
                }
            };

            // PCA: I can't justify this skip_variables flag. It was like this when I got here.
            let mut target = self.node_source_owned(&redir_node.target);
            let target_expanded = expand_one(
                &mut target,
                if no_exec() {
                    ExpandFlags {
                        skip_variables: true,
                        ..Default::default()
                    }
                } else {
                    ExpandFlags::default()
                },
                ctx,
                None,
            );

            if !target_expanded || target.is_empty() {
                // TODO: Improve this error message.
                let error_ret = self.report_error(
                    ctx,
                    STATUS_INVALID_ARGS,
                    redir_node,
                    sprintf!("Invalid redirection target: %s", target),
                );
                if oper.mode == RedirectionMode::Input && {
                    let redir_unexpanded = self.node_source(redir_node);
                    redir_unexpanded.starts_with(L!("<("))
                        && match locate_cmdsubst_range(
                            &redir_unexpanded[1..],
                            &mut 0,
                            false,
                            None,
                            None,
                        ) {
                            Ok(Some(cmdsub)) => cmdsub.opening_paren_offset() == 0,
                            _ => false,
                        }
                } {
                    eprintf!(
                        "If you wish to use process substitution, consider the psub command, see: `psub --help`\n"
                    );
                }
                return error_ret;
            }

            // Make a redirection spec from the redirect token.
            assert!(oper.is_valid(), "expected to have a valid redirection");
            let spec = RedirectionSpec::new(oper.fd, oper.mode, target);

            // Validate this spec.
            if spec.mode == RedirectionMode::Fd
                && !spec.is_close()
                && spec.get_target_as_fd().is_none()
            {
                return self.report_error(
                    ctx,
                    STATUS_INVALID_ARGS,
                    redir_node,
                    sprintf!(
                        "Requested redirection to '%s', which is not a valid file descriptor",
                        &spec.target
                    ),
                );
            }
            out_redirections.push(spec);

            if oper.stderr_merge {
                // This was a redirect like &> which also modifies stderr.
                // Also redirect stderr to stdout.
                out_redirections.push(get_stderr_merge());
            }
        }
        EndExecutionReason::Ok
    }

    fn run_1_job(
        &mut self,
        ctx: &mut OperationContext<'_>,
        job_node: &'tree ast::JobPipeline,
        associated_block: Option<BlockId>,
    ) -> EndExecutionReason {
        if let Some(ret) = self.check_end_execution(ctx) {
            return ret;
        }

        // We definitely do not want to execute anything if we're told we're --no-execute!
        if no_exec() {
            return EndExecutionReason::Ok;
        }

        // Increment the eval_level for the duration of this command.
        let _saved_eval_level = ctx.parser().push_scope(|s| s.eval_level += 1);

        // Save the executing node.
        let executing_node = self.node_ref(job_node);
        let _saved_node = ctx
            .parser()
            .current_node()
            .scoped_replace(Some(executing_node));

        // Profiling support.
        let finalize_profile_item = {
            let profile_item_id = ctx.parser().create_profile_item();
            let start_time = if profile_item_id.is_some() {
                ProfileItem::now()
            } else {
                0
            };
            move |ctx: &mut OperationContext<'_>, cmd: WString, skipped: bool| {
                let Some(profile_item_id) = profile_item_id else {
                    return;
                };
                let parser = ctx.parser();
                let eval_level = parser.scope().eval_level;
                let profile_item = &mut parser.profile_items_mut()[profile_item_id];
                profile_item.duration = ProfileItem::now() - start_time;
                profile_item.level = eval_level;
                profile_item.cmd = cmd;
                profile_item.skipped = skipped;
            }
        };

        let job_is_background = job_node.bg.is_some();
        let _timer = {
            let wants_timing = job_node_wants_timing(job_node);
            // It's an error to have 'time' in a background job.
            if wants_timing && job_is_background {
                return self.report_error(
                    ctx,
                    STATUS_INVALID_ARGS,
                    job_node,
                    ERROR_TIME_BACKGROUND.to_owned(),
                );
            }
            wants_timing.then(push_timer)
        };

        // When we encounter a block construct (e.g. while loop) in the general case, we create a "block
        // process" containing its node. This allows us to handle block-level redirections.
        // However, if there are no redirections, then we can just jump into the block directly, which
        // is significantly faster.
        if Self::job_is_simple_block(job_node) {
            return self.run_simple_block_job(
                ctx,
                job_node,
                associated_block,
                finalize_profile_item,
            );
        }

        let mut props = JobProperties {
            initial_background: job_is_background,
            ..Default::default()
        };
        {
            let parser = ctx.parser();
            let sc = parser.scope();
            props.skip_notification =
                sc.is_subshell || parser.is_block() || sc.is_event || !parser.is_interactive();
            props.from_event_handler = sc.is_event;
        }

        let mut job = Job::new(props, self.node_source_owned(job_node));

        // We are about to populate a job. One possible argument to the job is a command substitution
        // which may be interested in the job that's populating it, via '--on-job-exit caller'. Record
        // the job ID here.
        let caller_id = ctx
            .parser()
            .push_scope(move |s| s.caller_id = job.internal_job_id);

        // Populate the job. This may fail for reasons like command_not_found. If this fails, an error
        // will have been printed.
        let pop_result = self.populate_job_from_job_node(ctx, &mut job, job_node);
        drop(caller_id);

        // Clean up the job on failure or cancellation.
        if pop_result == EndExecutionReason::Ok {
            Self::setup_group(ctx, &mut job);
            assert!(job.group.is_some(), "Should have a group");
        }

        // Now that we're done mutating the Job, we can stick it in an Arc
        let job = Rc::new(job);

        if pop_result == EndExecutionReason::Ok {
            // Give the job to the parser - it will clean it up.
            {
                let parser = ctx.parser();
                parser.job_add(job.clone());

                // Actually execute the job.
                if !exec_job(parser, &job, self.block_io.clone()) {
                    // No process in the job successfully launched.
                    // Ensure statuses are set (fish-shell issue 7540).
                    if let Some(statuses) = job.statuses() {
                        parser.set_last_statuses(statuses);
                        parser.libdata_mut().status_count += 1;
                    }
                    remove_job(parser, &job);
                }

                // Update universal variables on external commands.
                // We only incorporate external changes if we had an external proc, for hysterical raisins.
                parser.sync_uvars_and_fire(job.has_external_proc() /* always */);
            }

            // If the job got a SIGINT or SIGQUIT, then we're going to start unwinding.
            if self.cancel_signal.is_none() {
                self.cancel_signal = job.group().get_cancel_signal();
            }
        }

        finalize_profile_item(
            ctx,
            job.command_str.clone(),
            pop_result != EndExecutionReason::Ok,
        );

        job_reap(ctx.parser(), false, Some(&self.block_io)); // clean up jobs
        pop_result
    }

    /// Runs `job_node`, a block statement with no redirections, directly rather than as a
    /// block process, and finalises its profiling item with `finalize_profile_item`.
    fn run_simple_block_job(
        &mut self,
        ctx: &mut OperationContext<'_>,
        job_node: &'tree ast::JobPipeline,
        associated_block: Option<BlockId>,
        finalize_profile_item: impl FnOnce(&mut OperationContext<'_>, WString, bool),
    ) -> EndExecutionReason {
        let mut block = None;
        let mut result =
            self.apply_variable_assignments(ctx, None, &job_node.variables, &mut block);
        let ctx = &mut **ScopeGuard::new(ctx, |ctx| {
            if let Some(block) = block {
                ctx.parser().pop_block(block);
            }
        });

        let statement = &job_node.statement;
        if result == EndExecutionReason::Ok {
            result = match statement {
                Statement::Block(block_statement) => {
                    self.run_block_statement(ctx, block_statement, associated_block)
                }
                Statement::Brace(brace_statement) => {
                    self.run_begin_statement(ctx, &brace_statement.jobs)
                }
                Statement::If(ifstmt) => self.run_if_statement(ctx, ifstmt, associated_block),
                Statement::Switch(switchstmt) => self.run_switch_statement(ctx, switchstmt),
                Statement::Not(_) | Statement::Decorated(_) => {
                    unreachable!("job_is_simple_block admits block statements alone")
                }
            };
        }

        finalize_profile_item(
            ctx,
            profiling_cmd_name_for_redirectable_block(statement, self.pstree()),
            false,
        );
        result
    }

    fn test_and_run_1_job_conjunction(
        &mut self,
        ctx: &mut OperationContext<'_>,
        jc: &'tree ast::JobConjunction,
        associated_block: Option<BlockId>,
    ) -> EndExecutionReason {
        // Test this job conjunction if it has an 'and' or 'or' decorator.
        // If it passes, then run it.
        if let Some(reason) = self.check_end_execution(ctx) {
            return reason;
        }
        // Maybe skip the job if it has a leading and/or.
        let mut skip = false;
        if let Some(deco) = &jc.decorator {
            let last_status = ctx.parser().last_status();
            match deco.keyword() {
                ParseKeyword::And => {
                    // AND. Skip if the last job failed.
                    skip = last_status != 0;
                }
                ParseKeyword::Or => {
                    // OR. Skip if the last job succeeded.
                    skip = last_status == 0;
                }
                _ => unreachable!("a job conjunction's decorator is 'and' or 'or' by the grammar"),
            }
        }
        // Skipping is treated as success.
        if skip {
            EndExecutionReason::Ok
        } else {
            self.run_job_conjunction(ctx, jc, associated_block)
        }
    }

    fn run_job_conjunction(
        &mut self,
        ctx: &mut OperationContext<'_>,
        job_expr: &'tree ast::JobConjunction,
        associated_block: Option<BlockId>,
    ) -> EndExecutionReason {
        if let Some(reason) = self.check_end_execution(ctx) {
            return reason;
        }
        let mut result = self.run_1_job(ctx, &job_expr.job, associated_block);
        for jc in &job_expr.continuations {
            if let Some(reason) = self.check_end_execution(ctx) {
                return reason;
            }
            // Check the conjunction type.
            let last_status = ctx.parser().last_status();
            let skip = match jc.conjunction.token_type() {
                ParseTokenType::AndAnd => {
                    // AND. Skip if the last job failed.
                    last_status != 0
                }
                ParseTokenType::OrOr => {
                    // OR. Skip if the last job succeeded.
                    last_status == 0
                }
                _ => unreachable!("a job conjunction continues by '&&' or '||' by the grammar"),
            };
            if !skip {
                result = self.run_1_job(ctx, &jc.job, associated_block);
            }
        }
        result
    }

    fn run_job_list(
        &mut self,
        ctx: &mut OperationContext<'_>,
        job_list_node: &'tree ast::JobList,
        associated_block: Option<BlockId>,
    ) -> EndExecutionReason {
        let mut result = EndExecutionReason::Ok;
        for jc in job_list_node {
            result = self.test_and_run_1_job_conjunction(ctx, jc, associated_block);
        }
        // Returns the result of the last job executed or skipped.
        result
    }

    fn run_andor_job_list(
        &mut self,
        ctx: &mut OperationContext<'_>,
        job_list_node: &'tree ast::AndorJobList,
        associated_block: Option<BlockId>,
    ) -> EndExecutionReason {
        let mut result = EndExecutionReason::Ok;
        for aoj in job_list_node {
            result = self.test_and_run_1_job_conjunction(ctx, &aoj.job, associated_block);
        }
        // Returns the result of the last job executed or skipped.
        result
    }

    fn populate_job_from_job_node(
        &mut self,
        ctx: &mut OperationContext<'_>,
        j: &mut Job,
        job_node: &'tree ast::JobPipeline,
    ) -> EndExecutionReason {
        // We are going to construct Process structures for every statement in the job.
        // Create processes. Each one may fail. We know how many there are.
        let mut processes: Vec<Process> = Vec::with_capacity(1 + job_node.continuation.len());
        let mut current = Process::new();
        let mut result = self.populate_job_process(
            ctx,
            j,
            &mut current,
            &job_node.statement,
            &job_node.variables,
        );

        // Construct Processes for job continuations (pipelines).
        for jc in &job_node.continuation {
            if result != EndExecutionReason::Ok {
                break;
            }
            // Handle the pipe, whose fd may not be the obvious stdout.
            let parsed_pipe = match PipeOrRedir::try_from(self.node_source(&jc.pipe)) {
                Ok(parsed_pipe) if parsed_pipe.is_valid() => parsed_pipe,
                _ => {
                    result = self.report_error(
                        ctx,
                        STATUS_INVALID_ARGS,
                        &jc.pipe,
                        sprintf!(ILLEGAL_FD_MESSAGE, self.node_source(&jc.pipe)),
                    );
                    break;
                }
            };
            current.pipe_write_fd = parsed_pipe.fd;
            if parsed_pipe.stderr_merge {
                // This was a pipe like &| which redirects both stdout and stderr.
                // Also redirect stderr to stdout.
                current.proc_redirection_specs.push(get_stderr_merge());
            }

            // Store the process and populate the next one (maybe with an error).
            processes.push(std::mem::replace(&mut current, Process::new()));
            result = self.populate_job_process(ctx, j, &mut current, &jc.statement, &jc.variables);
        }

        // Inform our processes of who is first and last
        current.is_last_in_job = true;
        processes.push(current);
        if let Some(first) = processes.first_mut() {
            first.is_first_in_job = true;
        }

        // Return what happened.
        if result == EndExecutionReason::Ok {
            // Link up the processes.
            j.processes = processes.into_boxed_slice();
        }
        result
    }

    // Assign a job group to the given job.
    fn setup_group(ctx: &mut OperationContext<'_>, j: &mut Job) {
        // We can use the parent group if it's compatible and we're not backgrounded.
        if ctx
            .job_group
            .as_ref()
            .is_some_and(|job_group| job_group.has_job_id() || !j.wants_job_id())
            && !j.is_initially_background()
        {
            j.group.clone_from(&ctx.job_group);
            return;
        }

        if j.processes[0].is_internal() || !Self::use_job_control(ctx) {
            // This job either doesn't have a pgroup (e.g. a simple block), or lives in fish's pgroup.
            j.group = Some(JobGroup::create(j.command_str.clone(), j.wants_job_id()));
        } else {
            // This is a "real job" that gets its own pgroup.
            j.processes[0].leads_pgrp = true;
            let wants_terminal = !ctx.parser().scope().is_event;
            j.group = Some(JobGroup::create_with_job_control(
                j.command_str.clone(),
                wants_terminal,
            ));
        }
        j.group().set_is_foreground(!j.is_initially_background());
        j.flags_mut().is_group_root = true;
    }

    // Return whether we should apply job control to our processes.
    fn use_job_control(ctx: &mut OperationContext<'_>) -> bool {
        if ctx.parser().is_command_substitution() {
            return false;
        }
        match get_job_control_mode() {
            JobControl::All => true,
            JobControl::Interactive => ctx.parser().is_interactive(),
            JobControl::None => false,
        }
    }
}

/// What an argument's wildcard that matches nothing does.
#[derive(Debug, Clone, Copy, PartialEq)]
enum WildcardNoMatchBehaviour {
    /// failglob
    Fail,
    /// nullglob
    Allow,
}
type AstArgsList<'a> = Vec<&'a ast::Argument>;

fn statement_is_redirectable_block(node: &ast::Statement) -> bool {
    match node {
        Statement::Decorated(_) | Statement::Not(_) => false,
        Statement::Block(_) | Statement::Brace(_) | Statement::If(_) | Statement::Switch(_) => true,
    }
}

/// Get the name of a redirectable block, for profiling purposes.
fn profiling_cmd_name_for_redirectable_block(
    node: &ast::Statement,
    pstree: &ParsedSource,
) -> WString {
    assert!(statement_is_redirectable_block(node));

    let source_range = node.source_range();

    let src_end = match node {
        Statement::Block(block_statement) => {
            let block_header = &block_statement.header;
            match block_header {
                BlockStatementHeader::For(node) => node.semi_nl.source_range().start(),
                BlockStatementHeader::While(node) => node.condition.source_range().start(),
                BlockStatementHeader::Function(node) => node.semi_nl.source_range().start(),
                BlockStatementHeader::Begin(node) => node.kw_begin.source_range().start(),
            }
        }
        Statement::Brace(brace_statement) => brace_statement.left_brace.source_range().start(),
        Statement::If(ifstmt) => ifstmt.if_clause.condition.job.source_range().end(),
        Statement::Switch(switchstmt) => switchstmt.semi_nl.source_range().start(),
        Statement::Not(_) | Statement::Decorated(_) => {
            unreachable!("the caller hands redirectable blocks alone to this function")
        }
    };

    assert!(src_end >= source_range.start(), "Invalid source end");

    // Get the source for the block, and cut it at the next statement terminator.
    let mut result = pstree.src[source_range.start()..src_end].to_owned();
    result.push_utfstr(L!("..."));
    result
}

/// Get a redirection from stderr to stdout (i.e. 2>&1).
fn get_stderr_merge() -> RedirectionSpec {
    let stdout_fileno_str = L!("1").to_owned();
    RedirectionSpec::new(STDERR_FILENO, RedirectionMode::Fd, stdout_fileno_str)
}

/// Decide if a job node should be 'time'd.
/// For historical reasons the 'not' and 'time' prefix are "inside out". That is, it's
/// 'not time cmd'. Note that a time appearing anywhere in the pipeline affects the whole job.
/// `sleep 1 | not time true` will time the whole job!
fn job_node_wants_timing(job_node: &ast::JobPipeline) -> bool {
    // Helper to return true if a node is 'not time ...' or 'not not time...' or...
    fn is_timed_not_statement(mut stat: &ast::Statement) -> bool {
        while let Statement::Not(ns) = stat {
            if ns.time.is_some() {
                return true;
            }
            stat = &ns.contents;
        }
        false
    }

    // Does our job have the job-level time prefix?
    if job_node.time.is_some() {
        return true;
    }

    // Do we have a 'not time ...' anywhere in our pipeline?
    if is_timed_not_statement(&job_node.statement) {
        return true;
    }
    for jc in &job_node.continuation {
        if is_timed_not_statement(&jc.statement) {
            return true;
        }
    }

    false
}

fn remove_job(parser: &mut Parser, job: &Rc<Job>) -> bool {
    let jobs = parser.jobs_mut();
    let num_jobs = jobs.len();
    for i in 0..num_jobs {
        if Rc::ptr_eq(&jobs[i], job) {
            jobs.remove(i);
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use crate::builtins::{
        STATUS_CMD_ERROR, STATUS_CMD_UNKNOWN, STATUS_EXPAND_ERROR, STATUS_ILLEGAL_CMD,
        STATUS_INVALID_ARGS, STATUS_NOT_EXECUTABLE, STATUS_UNMATCHED_WILDCARD,
    };
    use crate::common::{PROFILING_ACTIVE, PROGRAM_NAME};
    use crate::io::{IoBufferfill, IoChain};
    use crate::parser::Parser;
    use crate::prelude::*;
    use crate::tests::prelude::{TestParser, serial, test_init};

    /// What `script` writes to its standard output, run by a parser of its own whose
    /// errors are not printed, and the status it ends with.
    fn run(script: &wstr) -> (String, i32) {
        test_init();
        let mut parser = TestParser::new().suppressing_stderr();
        let said = captured(&mut parser, script);
        (said, parser.last_status())
    }

    /// What `script` writes to its standard output, run by `parser`.
    fn captured(parser: &mut Parser, script: &wstr) -> String {
        let filler = IoBufferfill::create().expect("a buffer for the script's output");
        let mut io = IoChain::new();
        io.push(filler.clone());
        parser.eval(script, &io);
        let output = IoBufferfill::finish(filler).newline_serialised();
        String::from_utf8(output).expect("the scripts write UTF-8")
    }

    /// What `script` writes to its standard output.
    fn output(script: &wstr) -> String {
        run(script).0
    }

    mod blocks {
        use super::{output, serial};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-9. Technique: decision-table. Oracle: specification.
        #[test]
        fn an_if_runs_the_first_branch_whose_condition_succeeds() {
            let _serial = serial();
            let script = L!("for c in 0 1 2
                if test $c = 0; echo if; else if test $c = 1; echo else-if; else; echo else; end
            end");
            assert_eq!(output(script), "if\nelse-if\nelse\n");
        }

        /// Verifies: REQ-SHELL-9. Technique: partition. Oracle: specification.
        #[test]
        fn an_if_with_no_branch_taken_ends_with_status_zero() {
            let _serial = serial();
            assert_eq!(
                output(L!("false; if false; echo x; end; echo $status")),
                "0\n"
            );
            assert_eq!(output(L!("if false; else; echo else; end")), "else\n");
        }

        /// Verifies: REQ-SHELL-9. Technique: scenario. Oracle: specification.
        #[test]
        fn a_while_loop_continues_and_breaks_as_its_body_says() {
            let _serial = serial();
            let script = L!("set i 0
                while test $i -lt 5
                    set i (math $i + 1)
                    if test $i -eq 2; continue; end
                    if test $i -eq 4; break; end
                    echo $i
                end");
            assert_eq!(output(script), "1\n3\n");
        }

        /// Verifies: REQ-SHELL-9. Technique: partition. Oracle: specification.
        #[test]
        fn a_while_loop_ends_with_its_body_s_last_status_or_zero() {
            let _serial = serial();
            assert_eq!(output(L!("false; while false; end; echo $status")), "0\n");
            let script = L!("set n 0; while test $n -lt 1; set n 1; false; end; echo $status");
            assert_eq!(output(script), "1\n");
        }

        /// Verifies: REQ-SHELL-9. Technique: scenario. Oracle: specification.
        #[test]
        fn a_for_loop_sets_its_variable_to_each_value_and_breaks() {
            let _serial = serial();
            let script = L!("for x in a b c d
                if test $x = c; continue; end
                if test $x = d; break; end
                echo $x
            end
            for x in; echo never; end");
            assert_eq!(output(script), "a\nb\n");
        }

        /// Verifies: REQ-SHELL-9. Technique: partition. Oracle: specification.
        #[test]
        fn a_for_loop_refuses_a_bad_or_read_only_variable_name() {
            let _serial = serial();
            let statuses = output(L!("for status in 1; end; echo $status
                for 'a b' in 1; end; echo $status
                for $no_such_variable in 1; end; echo $status"));
            let expected = format!(
                "{}\n{}\n{}\n",
                super::STATUS_INVALID_ARGS,
                super::STATUS_INVALID_ARGS,
                super::STATUS_EXPAND_ERROR
            );
            assert_eq!(statuses, expected);
        }

        /// Verifies: REQ-SHELL-9. Technique: partition. Oracle: specification.
        #[test]
        fn a_switch_runs_the_first_case_whose_pattern_matches() {
            let _serial = serial();
            let script = L!("for v in apple berry ''
                switch $v
                    case a'*'; echo A
                    case '*rr*' b; echo B
                    case ''; echo empty
                end
            end");
            assert_eq!(output(script), "A\nB\nempty\n");
        }

        /// Verifies: REQ-SHELL-9. Technique: boundary. Oracle: specification.
        #[test]
        fn a_switch_on_more_than_one_value_is_refused() {
            let _serial = serial();
            let script = L!("set -l v a b; switch $v; case '*'; echo matched; end; echo $status");
            assert_eq!(output(script), format!("{}\n", super::STATUS_INVALID_ARGS));
        }

        /// Verifies: REQ-SHELL-9. Technique: partition. Oracle: specification.
        #[test]
        fn begin_and_braces_run_their_body_with_its_redirections() {
            let _serial = serial();
            let script = L!("begin; echo a; end
                { echo b; }
                begin; echo c; end | string upper
                if true; echo d; end | string upper
                switch x; case x; echo e; end | string upper
                { echo f; } | string upper");
            assert_eq!(output(script), "a\nb\nC\nD\nE\nF\n");
        }

        /// Verifies: REQ-SHELL-9. Technique: decision-table. Oracle: specification.
        #[test]
        fn and_or_and_not_run_or_skip_as_the_last_status_says() {
            let _serial = serial();
            let script = L!("false; and echo no; or echo yes
                true; and echo and; or echo no
                true && echo a || echo b
                false && echo c || echo d
                not true; echo $status
                ! false; echo $status");
            assert_eq!(output(script), "yes\nand\na\nd\n1\n0\n");
        }

        /// Verifies: REQ-SHELL-9. Technique: scenario. Oracle: specification.
        #[test]
        fn a_function_is_defined_and_called_with_its_arguments() {
            let _serial = serial();
            let script = L!("function f -a x; echo $x $argv[2]; end; f 1 2; functions -e f");
            assert_eq!(output(script), "1 2\n");
            let (_, status) = super::run(L!("function f --no-such-option; end"));
            assert_eq!(status, super::STATUS_INVALID_ARGS);
        }
    }

    mod limits {
        use std::os::fd::AsRawFd as _;

        use nix::sys::memfd::{MFdFlags, memfd_create};

        use super::{STATUS_CMD_ERROR, STATUS_CMD_UNKNOWN, output, run, serial};
        use crate::prelude::*;

        /// How deep evaluations nest before the next is refused (REQ-SHELL-10).
        const EVALUATIONS: usize = if cfg!(feature = "tsan") { 250 } else { 500 };

        /// How deep function calls nest before the next is refused (REQ-SHELL-10).
        const CALLS: usize = 128;

        /// How deep a function that substitutes itself nests: to the depth of function calls,
        /// or, under the ThreadSanitizer build's lower evaluation depth, to where each call's two
        /// evaluation levels -- the job of the `echo`, and the job of the substitution -- reach
        /// that depth first (measured: 126).
        const SUBSTITUTED_CALLS: usize = if cfg!(feature = "tsan") { 126 } else { CALLS };

        /// Runs `script` on a thread of a 64 MiB stack: hundreds of nested evaluations take more
        /// than a test thread's default 2 MiB in a build without optimisation.
        fn run_deep(script: WString) -> (String, i32) {
            std::thread::Builder::new()
                .stack_size(64 << 20)
                .spawn(move || run(&script))
                .expect("a thread for the evaluation")
                .join()
                .expect("the evaluation ends without a panic")
        }

        /// Verifies: REQ-SHELL-11. Technique: partition. Oracle: specification.
        ///
        /// The body is refused before it runs -- no level of it appends to `after`, as each
        /// would if the calls stopped only at the call-stack limit -- and a body that starts
        /// with the command of the function's name, not the function, is no recursion.
        #[test]
        fn a_function_that_calls_itself_first_is_refused() {
            let _serial = serial();
            let script = L!("set -g after
                function f; f; set -ga after x; end; f; echo $status (count $after)
                function g; true | g; set -ga after x; end; g; echo $status (count $after)
                function m4_piped; true | cat | m4_piped; set -ga after x; end
                m4_piped; echo $status (count $after)
                function h; command no_such_command_of_aosh_tests; end; h; echo $status
                functions -e f g m4_piped h; set -e after");
            assert_eq!(
                output(script),
                format!(
                    "{STATUS_CMD_ERROR} 0\n{STATUS_CMD_ERROR} 0\n{STATUS_CMD_ERROR} 0\n\
                     {STATUS_CMD_UNKNOWN}\n"
                )
            );
        }

        /// Verifies: REQ-SHELL-10. Technique: boundary. Oracle: specification.
        #[test]
        fn mutual_recursion_stops_at_the_call_stack_limit() {
            let _serial = serial();
            let script = L!("function a; set -g depth (math $depth + 1); b; end
                function b; a; end
                set -g depth 0
                a
                echo $status $depth
                functions -e a b; set -e depth");
            // The calls are counted only once the jobs around them nest deeper than 128, so the
            // 129th call, whose caller's job is the 128th, runs too (fish 4.10.0's
            // `function_stack_is_overflowing`); of those 129 calls, `a` makes every second one,
            // the first and the last among them.
            assert_eq!(
                output(script),
                format!("{STATUS_CMD_ERROR} {}\n", (CALLS + 1).div_ceil(2))
            );
        }

        /// Verifies: REQ-SHELL-10. Technique: boundary. Oracle: specification.
        #[test]
        fn nested_evaluations_stop_at_their_limits() {
            let _serial = serial();
            // An `eval` of itself stops at the evaluation depth, a function substituting itself at
            // the depth of function calls; the error is the substitution's alone, so the
            // outermost `echo` prints an empty line and succeeds.
            let (said, status) = run_deep(WString::from(
                "set -g depth
                set -g again 'set -g depth $depth x; eval $again'
                eval $again; echo $status; count $depth
                set -g depth
                function s; set -g depth $depth x; echo (s); end; s; echo $status
                count $depth
                functions -e s; set -e depth again",
            ));
            assert_eq!(
                said,
                format!("{STATUS_CMD_ERROR}\n{EVALUATIONS}\n\n0\n{SUBSTITUTED_CALLS}\n")
            );
            assert_eq!(status, 0);
        }

        /// Verifies: REQ-SHELL-10. Technique: boundary. Oracle: specification.
        ///
        /// A function's body is bounded by the depth of function calls alone: 110 calls, each
        /// six jobs deep, nest far deeper than the evaluation depth and still run to their end.
        #[test]
        fn calls_within_their_limit_run_however_deep_their_blocks_nest() {
            let _serial = serial();
            let (said, status) = run_deep(WString::from(
                "set -g calls
                function f
                    begin; begin; begin; begin
                        set -g calls $calls x
                        if not set -q calls[110]; f; end
                    end; end; end; end
                end
                f; echo $status; count $calls
                functions -e f; set -e calls",
            ));
            assert_eq!(said, "0\n110\n");
            assert_eq!(status, 0);
        }

        /// Verifies: REQ-SHELL-10. Technique: boundary. Oracle: specification.
        ///
        /// A file that sources itself is a top-level evaluation of no function's body, held to
        /// the evaluation depth as an `eval` of itself is (the coordinator's ruling 2 (a); fish
        /// 4.10.0 nests it until the thread's stack overflows).
        #[test]
        fn a_file_that_sources_itself_stops_at_the_evaluation_depth() {
            let _serial = serial();
            let file = memfd_create(c"sources-itself.fish", MFdFlags::MFD_CLOEXEC)
                .expect("a memory file for the script");
            let path = format!("/proc/self/fd/{}", file.as_raw_fd());
            std::fs::write(&path, format!("set -g depth $depth x; source {path}\n"))
                .expect("the memory file is writable");
            let (said, status) = run_deep(WString::from(format!(
                "set -g depth
                source {path}; echo $status; count $depth
                set -e depth"
            )));
            drop(file);
            assert_eq!(said, format!("{STATUS_CMD_ERROR}\n{EVALUATIONS}\n"));
            assert_eq!(status, 0);
        }
    }

    mod commands {
        use super::{
            PROGRAM_NAME, STATUS_CMD_UNKNOWN, STATUS_ILLEGAL_CMD, STATUS_INVALID_ARGS,
            STATUS_NOT_EXECUTABLE, STATUS_UNMATCHED_WILDCARD, output, run, serial,
        };
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-452. Technique: partition. Oracle: specification.
        #[test]
        fn an_unknown_command_ends_with_status_127() {
            let _serial = serial();
            let (_, status) = run(L!("no_such_command_of_aosh_tests a"));
            assert_eq!(status, STATUS_CMD_UNKNOWN);
        }

        /// Verifies: REQ-SHELL-452. Technique: partition. Oracle: specification.
        #[test]
        fn an_unknown_command_is_handed_to_fish_command_not_found() {
            let _serial = serial();
            // The handler's output goes to standard error; it says what it was handed through a
            // global variable instead.
            let script = L!("function fish_command_not_found; set -g handed $argv; end
                no_such_command_of_aosh_tests 'a b'; echo $status $handed
                functions -e fish_command_not_found; set -e handed");
            assert_eq!(
                output(script),
                format!("{STATUS_CMD_UNKNOWN} no_such_command_of_aosh_tests a b\n")
            );
        }

        /// Verifies: REQ-SHELL-452. Technique: partition. Oracle: specification.
        #[test]
        fn a_path_through_a_file_or_to_a_plain_file_is_not_executable() {
            let _serial = serial();
            assert_eq!(run(L!("/etc/passwd/x")).1, STATUS_NOT_EXECUTABLE);
            assert_eq!(run(L!("/etc/passwd")).1, STATUS_NOT_EXECUTABLE);
            // A directory of `$PATH` that is a file is no place to look in: the command is
            // not found.
            let script = L!("set -l PATH /etc/passwd; no_such_command_of_aosh_tests");
            assert_eq!(run(script).1, STATUS_CMD_UNKNOWN);
        }

        /// Verifies: REQ-SHELL-452. Technique: partition. Oracle: specification.
        #[test]
        fn a_command_that_expands_to_nothing_or_a_keyword_is_refused() {
            let _serial = serial();
            let script = L!("set -l empty ''; $empty; echo $status
                set -l keyword if; $keyword; echo $status
                set -l none; $none; echo $status");
            let illegal = format!("{STATUS_ILLEGAL_CMD}\n");
            assert_eq!(output(script), illegal.repeat(3));
        }

        /// Verifies: REQ-SHELL-452. Technique: partition. Oracle: specification.
        #[test]
        fn a_wildcard_that_matches_nothing_fails_but_where_allowed() {
            let _serial = serial();
            let failing = format!("{STATUS_UNMATCHED_WILDCARD}\n");
            for script in [
                L!("echo no_such_file_of_aosh_tests*; echo $status"),
                L!("no_such_command_of_aosh_tests no_such_file_of_aosh_tests*; echo $status"),
                L!("switch no_such_file_of_aosh_tests*; end; echo $status"),
                L!("no_such_file_of_aosh_tests*; echo $status"),
            ] {
                assert_eq!(output(script), failing, "{script}");
            }
            let allowed = L!("set x no_such_file_of_aosh_tests*; count $x
                for f in no_such_file_of_aosh_tests*; echo $f; end; echo $status");
            // `count` of nothing prints 0 and fails (doc_src/cmds/count.rst); the loop over
            // nothing runs no command and keeps that status.
            assert_eq!(output(allowed), "0\n1\n");
        }

        /// Verifies: REQ-SHELL-9. Technique: scenario. Oracle: specification.
        #[test]
        fn variable_assignments_hold_for_their_command_alone() {
            let _serial = serial();
            // A variable's error names the program, as the Shell's start sets it.
            let _ = PROGRAM_NAME.set(L!("aosh"));
            let script = L!("function show; echo $FOO; end
                FOO=bar show
                FOO=one BAR=two begin; echo $FOO $BAR; end
                echo [$FOO]
                functions -e show");
            // A word with an empty variable expands to nothing (fish's cartesian product), so the
            // last echo prints an empty line.
            assert_eq!(output(script), "bar\none two\n\n");
            // A read-only variable is not set, and the command it was to hold for does not run.
            assert_eq!(output(L!("status=1 echo ran")), "");
        }

        /// Verifies: REQ-SHELL-452. Technique: partition. Oracle: specification.
        #[test]
        fn a_bad_redirection_is_refused() {
            let _serial = serial();
            let refused = format!("{STATUS_INVALID_ARGS}\n");
            for script in [
                L!("set -l none; echo a > $none; echo $status"),
                L!("echo a >&nofd; echo $status"),
                L!("cat <(true); echo $status"),
            ] {
                assert_eq!(output(script), refused, "{script}");
            }
        }

        /// Verifies: REQ-SHELL-452. Technique: partition. Oracle: specification.
        #[test]
        fn pipes_and_merged_streams_reach_the_next_command() {
            let _serial = serial();
            let script = L!("echo a | string upper
                begin; echo b >&2; end &| string upper
                begin; echo c; end &> /dev/null; echo $status");
            assert_eq!(output(script), "A\nB\n0\n");
        }

        /// Verifies: REQ-SHELL-452. Technique: partition. Oracle: specification.
        #[test]
        fn time_is_refused_for_a_background_job() {
            let _serial = serial();
            assert_eq!(run(L!("time true &")).1, STATUS_INVALID_ARGS);
        }

        /// Verifies: REQ-SHELL-452. Technique: scenario. Oracle: specification.
        #[test]
        fn a_directory_given_as_a_command_is_changed_into() {
            let _serial = serial();
            let before = std::env::current_dir().expect("the test's working directory");
            let said = output(L!("/; echo $PWD"));
            let after = std::env::current_dir().expect("the working directory changed into");
            std::env::set_current_dir(&before).expect("the test's directory is restored");
            assert_eq!(said, "/\n");
            assert_eq!(after, std::path::Path::new("/"));
        }
    }

    mod profiling {
        use super::{PROFILING_ACTIVE, TestParser, captured, serial, test_init};
        use crate::prelude::*;

        /// Profiling switched on for as long as it lives, off again also when a test fails.
        struct Profiling;

        impl Profiling {
            fn on() -> Self {
                PROFILING_ACTIVE.store(true);
                Profiling
            }
        }

        impl Drop for Profiling {
            fn drop(&mut self) {
                PROFILING_ACTIVE.store(false);
            }
        }

        /// Verifies: REQ-SHELL-443. Technique: scenario. Oracle: specification.
        ///
        /// A profiled script writes what it writes unprofiled, and each job it ran is an item
        /// of the profile with its nesting level and its command (`doc_src/cmds/aosh.rst`,
        /// `--profile`): a block by its header up to the first job of its own, which for
        /// `begin` is nothing (fish 4.10.0 cuts it before the keyword), then `...`.
        #[test]
        fn a_profiled_script_runs_as_it_would_unprofiled() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new().suppressing_stderr();
            let profiling = Profiling::on();
            let said = captured(&mut parser, L!("begin; echo a; end; echo b | string upper"));
            drop(profiling);
            assert_eq!(said, "a\nB\n");
            let items: Vec<(isize, String)> = parser
                .profile_items_mut()
                .iter()
                .map(|item| (item.level, item.cmd.to_string()))
                .collect();
            assert_eq!(
                items,
                [
                    (0, "...".to_owned()),
                    (1, "echo a".to_owned()),
                    (0, "echo b | string upper".to_owned()),
                ]
            );
        }
    }

    /// What ends a job list early -- `exit`, `return`, a condition that fails to run -- and
    /// the branches a script takes around it.
    mod flow {
        use super::{STATUS_EXPAND_ERROR, output, run, serial};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-9. Technique: scenario. Oracle: specification.
        ///
        /// `exit` ends the script with its status; nothing after it runs.
        #[test]
        fn exit_ends_the_script_with_its_status() {
            let _serial = serial();
            assert_eq!(run(L!("echo a; exit 4; echo b")), ("a\n".to_owned(), 4));
        }

        /// Verifies: REQ-SHELL-9. Technique: partition. Oracle: specification.
        ///
        /// `return` ends its function from inside a loop, an `&&` chain and an `if` condition:
        /// the rest of the loop, the chain and the other branches are skipped.
        #[test]
        fn return_ends_its_function_from_loops_chains_and_conditions() {
            let _serial = serial();
            let script = L!(
                "function m4_in_loop; for i in 1 2; return 5; end; echo no; end
                m4_in_loop; echo $status
                function m4_in_chain; return 6 && echo no; echo no; end
                m4_in_chain; echo $status
                function m4_in_condition
                    if return 7; echo no; else if true; echo no; else; echo no; end
                end
                m4_in_condition; echo $status
                functions -e m4_in_loop m4_in_chain m4_in_condition"
            );
            assert_eq!(output(script), "5\n6\n7\n");
        }

        /// Verifies: REQ-SHELL-9. Technique: partition. Oracle: specification.
        ///
        /// An `if` whose condition cannot run takes the branch of a failed condition; one whose
        /// condition fails but whose `or` tail succeeds takes its own.
        #[test]
        fn an_if_takes_its_branch_by_the_whole_condition() {
            let _serial = serial();
            let script = L!("set -l m4_nothing
                if $m4_nothing; echo yes; else; echo no; end
                if false; or true; echo tail; end");
            assert_eq!(output(script), "no\ntail\n");
        }

        /// Verifies: REQ-SHELL-9. Technique: partition. Oracle: specification.
        ///
        /// A `switch` that no case matches runs nothing and goes on; a case whose pattern fails
        /// to expand matches nothing, and the next case is tried; a value that fails to expand
        /// stops the `switch` with the status of an expansion error.
        #[test]
        fn a_switch_tries_each_case_and_refuses_a_value_it_cannot_expand() {
            let _serial = serial();
            let script = L!("set -l v a
                switch x; case y; echo y; end; echo after
                switch a; case $v[x]; echo bad; case a; echo a; end
                switch $v[x]; case '*'; echo any; end; echo $status");
            assert_eq!(output(script), format!("after\na\n{STATUS_EXPAND_ERROR}\n"));
        }

        /// Verifies: REQ-SHELL-452. Technique: partition. Oracle: specification.
        ///
        /// A variable assignment before a command, and a function's name, that fail to expand
        /// stop their statement with the status of an expansion error; the command does not run.
        #[test]
        fn an_assignment_or_a_function_name_that_cannot_expand_is_refused() {
            let _serial = serial();
            let script = L!("set -l v a
                m4_assigned=$v[x] echo no; echo $status
                function $v[x]; echo no; end; echo $status");
            let refused = format!("{STATUS_EXPAND_ERROR}\n");
            assert_eq!(output(script), refused.repeat(2));
        }
    }

    /// Commands that are refused or fail before they run, and how a job that launches nothing
    /// ends.
    mod failures {
        use super::{
            STATUS_CMD_ERROR, STATUS_CMD_UNKNOWN, STATUS_ILLEGAL_CMD, STATUS_INVALID_ARGS,
            STATUS_NOT_EXECUTABLE, TestParser, captured, output, run, serial, test_init,
        };
        use crate::io::IoChain;
        use crate::parse_constants::ParseTreeFlags;
        use crate::parse_execution::ExecutionContext;
        use crate::parse_tree::parse_source;
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-452. Technique: boundary. Oracle: specification.
        ///
        /// A redirection whose descriptor is too large for one is read by the tokenizer, and
        /// refused when its command runs, which then does not run: status 2.
        #[test]
        fn a_redirection_of_a_descriptor_too_large_is_refused() {
            let _serial = serial();
            let script = L!("echo ran 99999999999>/dev/null; echo $status");
            assert_eq!(output(script), format!("{STATUS_INVALID_ARGS}\n"));
        }

        /// Verifies: REQ-SHELL-452. Technique: scenario. Oracle: specification.
        ///
        /// A function its own argument's command substitution erases is resolved before the
        /// substitution runs and gone after it: the call ends without running anything, and the
        /// status stays the substitution's (1, where the definition before it left 0).
        #[test]
        fn a_function_its_own_argument_erases_does_not_run() {
            let _serial = serial();
            let script = L!("function m4_gone; echo ran; end
                m4_gone (functions -e m4_gone; false); echo $status
                functions -q m4_gone; echo $status");
            assert_eq!(output(script), "1\n1\n");
        }

        /// Verifies: REQ-SHELL-452. Technique: partition. Oracle: specification.
        ///
        /// A command word that fails to expand is an illegal command; a name no function may
        /// have, an unknown command; `builtin` runs the builtin; a `$PATH` directory that is
        /// an executable file holds no command, and the command is refused as not executable,
        /// a component of its path being no directory.
        #[test]
        fn commands_are_resolved_or_refused_by_their_word() {
            let _serial = serial();
            let script = L!("set -l v a
                $v[x] arg; echo $status
                '-m4_no_such_function' arg; echo $status
                builtin echo built
                begin; set -l PATH /bin/sh; m4_no_such_command; echo $status; end");
            assert_eq!(
                output(script),
                format!(
                    "{STATUS_ILLEGAL_CMD}\n{STATUS_CMD_UNKNOWN}\nbuilt\n{STATUS_NOT_EXECUTABLE}\n"
                )
            );
        }

        /// Verifies: REQ-SHELL-452. Technique: partition. Oracle: specification.
        ///
        /// A pipeline stops at the first process that cannot be made: the illegal command's
        /// status, and nothing of the pipeline runs; a pipe of a descriptor beyond any is
        /// refused with the status of invalid arguments.
        #[test]
        fn a_pipeline_with_a_process_that_cannot_be_made_runs_nothing() {
            let _serial = serial();
            let script = L!("set -l m4_nothing
                echo a | $m4_nothing | cat; echo $status
                echo a 2147483648>| cat; echo $status");
            assert_eq!(
                output(script),
                format!("{STATUS_ILLEGAL_CMD}\n{STATUS_INVALID_ARGS}\n")
            );
        }

        /// Verifies: REQ-SHELL-452. Technique: scenario. Oracle: specification.
        ///
        /// A job whose only process cannot open its redirection launches nothing and ends with
        /// status 1; the next job runs.
        #[test]
        fn a_job_that_launches_nothing_ends_with_status_one() {
            let _serial = serial();
            let script = L!("echo a > /nonexistent-m4-directory/file; echo $status");
            assert_eq!(output(script), format!("{STATUS_CMD_ERROR}\n"));
        }

        /// Verifies: REQ-SHELL-452. Technique: partition. Oracle: specification.
        ///
        /// `time` is refused for a job in the background also behind `not`, and in any process
        /// of the pipeline.
        #[test]
        fn time_behind_not_is_refused_in_the_background() {
            let _serial = serial();
            assert_eq!(run(L!("not time true &")).1, STATUS_INVALID_ARGS);
            assert_eq!(run(L!("true | not time true &")).1, STATUS_INVALID_ARGS);
        }

        /// Verifies: REQ-SHELL-452. Technique: scenario. Oracle: observation.
        ///
        /// A `cd` function stands in for the builtin where a directory is given as a command,
        /// and is handed the directory after `--`.
        #[test]
        fn a_directory_given_as_a_command_goes_through_a_cd_function() {
            let _serial = serial();
            let script = L!("function cd; echo wrapped $argv; end
                /
                functions -e cd");
            assert_eq!(output(script), "wrapped -- /\n");
        }

        /// Verifies: REQ-SHELL-7. Technique: scenario. Oracle: observation.
        ///
        /// An error is reported on standard error where the parser does not hold it back, and
        /// the status is set as when it does.
        #[test]
        fn an_error_is_reported_where_not_held_back() {
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new();
            let said = captured(&mut parser, L!("set -l v a; $v[x]; echo $status"));
            assert_eq!(said, format!("{STATUS_ILLEGAL_CMD}\n"));
        }

        /// Verifies: REQ-SHELL-3. Technique: scenario. Oracle: observation.
        ///
        /// An executor's debug form names it and its cancellation signal, and nothing of the
        /// script it holds.
        #[test]
        fn an_execution_context_is_described_without_its_script() {
            let source = parse_source(L!("echo").to_owned(), ParseTreeFlags::default(), None)
                .expect("echo parses");
            let described = format!("{:?}", ExecutionContext::new(&source, IoChain::new()));
            assert_eq!(described, "ExecutionContext { cancel_signal: None, .. }");
        }

        /// Verifies: REQ-SHELL-3. Technique: boundary. Oracle: invariant.
        ///
        /// An execution context holds the nodes of the tree it borrowed alone: one asked to hold
        /// a node of another tree stops the program rather than name a node it does not run.
        #[test]
        #[should_panic(expected = "an execution context runs the nodes of the tree it borrowed")]
        fn an_execution_context_asked_for_a_node_of_another_tree_panics() {
            let parsed = |text: &wstr| {
                parse_source(text.to_owned(), ParseTreeFlags::default(), None).expect("echo parses")
            };
            let (source, other) = (parsed(L!("echo")), parsed(L!("echo")));
            let context = ExecutionContext::new(&source, IoChain::new());
            let _ = context.node_ref(&other.ast.top()[0].job);
        }
    }

    /// What a function keeps of the script it was defined in.
    mod kept_nodes {
        use std::sync::Arc;

        use super::{TestParser, captured, serial, test_init};
        use crate::ast::{self, Node as _};
        use crate::function;
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-3. Technique: scenario. Oracle: specification.
        ///
        /// A function keeps the node of its definition past the run of the script that
        /// defined it: the script's text and tree are held by the function alone, and after
        /// a second script is parsed and run, the function's node still names its own
        /// definition, whose text is the function as written, and runs its body
        /// (`doc_src/cmds/function.rst`).
        #[test]
        fn a_function_s_node_outlives_its_script_and_names_its_definition_as_written() {
            const DEFINITION: &str = "function n1_kept\n    echo kept body\nend";
            let _serial = serial();
            test_init();
            let mut parser = TestParser::new();
            let mut script = L!(DEFINITION).to_owned();
            script.push('\n');
            assert_eq!(captured(&mut parser, &script), "");
            let defined = function::get_props(L!("n1_kept")).expect("the script defines it");
            let source = defined.func_node.parsed_source_ref();
            assert_eq!(
                Arc::strong_count(source),
                1,
                "the function alone holds its script"
            );
            drop(defined);

            let second = L!("function n1_other\n    echo other body\nend\nn1_other\n");
            assert_eq!(captured(&mut parser, second), "other body\n");

            let kept = function::get_props(L!("n1_kept")).expect("the function stays defined");
            let definition: &ast::BlockStatement = kept
                .func_node
                .parsed_source()
                .ast
                .walk()
                .find_map(|node| node.cast())
                .expect("the script defines the function");
            assert!(
                ast::is_same_node(&*kept.func_node, definition),
                "the kept node is still that very definition"
            );
            assert_eq!(kept.func_node.source_str(), &*script);
            let written = kept.func_node.try_source(kept.func_node.source_str());
            assert_eq!(written, Some(L!(DEFINITION)));
            assert_eq!(captured(&mut parser, L!("n1_kept")), "kept body\n");
            assert_eq!(
                captured(&mut parser, L!("functions -e n1_kept n1_other")),
                ""
            );
        }
    }

    /// Blocks whose redirections cannot be set up.
    mod block_redirections {
        use super::{STATUS_INVALID_ARGS, output, serial};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-452. Technique: partition. Oracle: specification.
        ///
        /// A block whose redirection target fails to expand does not run, and ends with the
        /// status of invalid arguments.
        #[test]
        fn a_block_with_a_redirection_it_cannot_expand_does_not_run() {
            let _serial = serial();
            let script = L!("set -l v a; begin; echo no; end > $v[x]; echo $status");
            assert_eq!(output(script), format!("{STATUS_INVALID_ARGS}\n"));
        }
    }

    /// The process group of a job that runs an external program, by the job control mode.
    mod job_groups {
        use super::{output, serial, test_init};
        use crate::prelude::*;
        use crate::proc::{JobControl, get_job_control_mode, set_job_control_mode};
        use crate::signal::{signal_reset_handlers, signal_set_handlers};

        /// Puts back the job control mode a test found, and the default handlers of signals
        /// `test_init` leaves, when the test ends, however it ends.
        struct Restore(JobControl);

        impl Drop for Restore {
            fn drop(&mut self) {
                set_job_control_mode(self.0);
                signal_reset_handlers();
            }
        }

        /// Verifies: REQ-SHELL-456. Technique: decision-table. Oracle: specification.
        ///
        /// With job control in force -- mode `full` -- a job whose first process is external
        /// runs in a process group of its own, led by that process, so `jobs -g` names the
        /// process's own ID; with mode `interactive` in a Shell that is not interactive, with
        /// mode `none`, and in a command substitution, it stays in the Shell's group and has no
        /// group to name. The Shell's handlers of signals are installed as a started Shell has
        /// them (`test_init` resets every handler): without the one of SIGCHLD no child's end is
        /// ever seen.
        #[test]
        fn an_external_job_leads_its_own_group_only_under_job_control() {
            let _serial = serial();
            test_init();
            let _restore = Restore(get_job_control_mode());
            // Interactive handlers, as the SIGINT test takes them: they ignore SIGTTOU, so that
            // handing a terminal back from a foreground job's group cannot stop the test binary
            // where its standard input is a terminal.
            signal_set_handlers(true);
            let script = L!("command sleep 10 &
                if test (jobs -g) = $last_pid; echo own; else; jobs -g; end
                kill $last_pid; wait
                echo (command sleep 10 &; jobs -g; kill $last_pid; wait)
                command true; echo $status");
            for (mode, name, expected) in [
                (JobControl::All, "full", "own\n-\n0\n"),
                (JobControl::Interactive, "interactive", "-\n-\n0\n"),
                (JobControl::None, "none", "-\n-\n0\n"),
            ] {
                set_job_control_mode(mode);
                assert_eq!(output(script), expected, "job control {name}");
            }
        }
    }
}
