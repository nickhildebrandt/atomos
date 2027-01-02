// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/complete.rs`; the completer split from
//! complete.rs, its long functions split into helpers and its tests split by
//! concern.
//!
//! The computation of one command line's completions: the command and its
//! arguments found under the cursor, the rules of the command and of every
//! command it wraps tried against them, and the files, variables, accounts,
//! functions, builtins and abbreviations the token may name (fish 4.10.0's
//! `doc_src/completions.rst` and `doc_src/interactive.rst`, "Tab Completion").

use std::collections::{HashMap, HashSet};
use std::mem;
use std::sync::Arc;

use atomos_aosh_common::{ScopeGuard, UnescapeFlags, UnescapeStringStyle, escape, unescape_string};
use atomos_aosh_wcstringutil::{string_fuzzy_match_string, string_prefixes_string};
use atomos_aosh_widestring::WExt as _;

use super::{
    COMPLETION_AUTOLOADER, COMPLETION_MAP, CompleteEntryOpt, CompleteFlags, CompleteOptionType,
    Completion, CompletionEntry, CompletionEntryKey, CompletionOverflow, CompletionReceiver,
    CompletionRequestOptions, DescriptionFunc, FileCompletionPolicy, complete_get_wrap_targets,
    complete_load, const_desc, lock,
};
use crate::ast::unescape_keyword;
use crate::builtins::builtin_exists;
use crate::env::{EnvMode, EnvStackSetResult, Environment};
use crate::exec::exec_subshell;
use crate::expand::{
    self, ExpandFlags, ExpandResultCode, ForCdArgument, PathFilter, expand_one, expand_string,
    expand_to_receiver,
};
use crate::flog::{flog, flogf};
use crate::function;
use crate::operation_context::OperationContext;
use crate::parse_constants::SourceRange;
use crate::parse_util::{get_process_extent, unescape_wildcards};
use crate::parser::{Block, BlockId, Parser, ParserEnvSetMode};
use crate::parser_keywords::parser_keywords_is_subcommand;
use crate::path::{path_get_path, path_try_get_path};
use crate::prelude::*;
use crate::reader::{get_quote, is_backslashed};
use crate::tokenizer::{Tok, TokFlags, TokenType, Tokenizer, variable_assignment_equals_pos};
use crate::wildcard::{wildcard_complete, wildcard_match};
use crate::wutil::wrealpath;

/// How deep completions may call completions (a rule's condition or
/// arguments completing a command line again) before a cycle is assumed.
const MAXIMUM_RECURSION_DEPTH: u32 = 24;

/// How deep a wrap chain is followed before a cycle is assumed.
const MAXIMUM_WRAP_DEPTH: usize = 24;

/// Bag of data to support expanding a command's arguments using custom completions, including
/// the wrap chain.
struct CustomArgData<'a> {
    /// The unescaped argument before the argument which is being completed, or empty if none.
    previous_argument: WString,
    /// The unescaped argument which is being completed, or empty if none.
    current_argument: WString,
    /// Whether a -- has been encountered, which suppresses options.
    had_ddash: bool,
    /// Whether to perform file completions.
    /// This is an "out" parameter of the wrap chain walk: if any wrapped command has an opinion
    /// (`--no-files` or `--force-files`), this is updated to match.
    file_policy: FileCompletionPolicy,
    /// Depth in the wrap chain.
    wrap_depth: usize,
    /// The list of variable assignments: escaped strings of the form VAR=VAL.
    /// This may be temporarily appended to as we explore the wrap chain.
    /// When completing, variable assignments are really set in a local scope.
    var_assignments: &'a mut Vec<WString>,
    /// The set of wrapped commands which we have visited, and so should not be explored again.
    visited_wrapped_commands: HashSet<WString>,
}

impl<'a> CustomArgData<'a> {
    /// The data of a command whose arguments are not yet known.
    fn new(var_assignments: &'a mut Vec<WString>) -> Self {
        Self {
            previous_argument: WString::new(),
            current_argument: WString::new(),
            had_ddash: false,
            file_policy: FileCompletionPolicy::Inherit,
            wrap_depth: 0,
            var_assignments,
            visited_wrapped_commands: HashSet::new(),
        }
    }
}

/// Where the cursor stands among a command's arguments.
struct ArgumentPosition<'a> {
    /// Whether the token completed is a redirection's target.
    in_redirection: bool,
    /// Whether a `--` stands before the token completed.
    had_ddash: bool,
    /// The (escaped) token completed, empty where the cursor stands in whitespace.
    current_argument: &'a wstr,
    /// The (escaped) argument before it, or empty.
    previous_argument: &'a wstr,
}

impl<'a> ArgumentPosition<'a> {
    /// The position of the cursor at `cursor_pos` of `cmdline`, where
    /// `current` is the token at or before the cursor and `preceding` the
    /// process's tokens before it, the command first.
    fn of(
        preceding: &[Tok],
        current: &Tok,
        cmdline: &'a wstr,
        cursor_pos: usize,
        position_in_statement: usize,
    ) -> Self {
        let mut position = Self {
            in_redirection: current.type_ == TokenType::Redirect,
            had_ddash: false,
            current_argument: L!(""),
            previous_argument: L!(""),
        };
        if current.type_ != TokenType::String
            || !current.location_in_or_at_end_of_source_range(position_in_statement)
        {
            return position;
        }
        // If the cursor is in whitespace, then the "current" argument is empty and the
        // previous argument is the matching one. But if the cursor was in or at the end
        // of the argument, then the current argument is the matching one, and the
        // previous argument is the one before it.
        let current_token = current.get_source(cmdline);
        if current.location_in_or_at_end_of_source_range(cursor_pos) {
            position.current_argument = current_token;
            // The command precedes every argument, so a previous token is there.
            let previous = preceding.last();
            position.previous_argument = previous
                .filter(|previous| previous.type_ == TokenType::String)
                .map_or(L!(""), |previous| previous.get_source(cmdline));
            position.in_redirection =
                previous.is_some_and(|previous| previous.type_ == TokenType::Redirect);
        } else {
            position.previous_argument = current_token;
        }
        // Check to see if we have a preceding double-dash.
        position.had_ddash = preceding.iter().any(|tok| tok.get_source(cmdline) == "--");
        position
    }
}

/// The tokens of the process the cursor at `cursor_pos` stands in, without
/// the variable assignments before the cursor that lead it, which are
/// returned beside them as escaped `VAR=VAL` strings; for an
/// autosuggestion, without the leading keywords that take a command (`and`,
/// `not`, ...) either (fish-shell issue 6249).
fn process_tokens(
    cmdline: &wstr,
    cursor_pos: usize,
    position_in_statement: usize,
    is_autosuggest: bool,
) -> (Vec<Tok>, Vec<WString>, usize) {
    let mut tokens = Vec::new();
    get_process_extent(cmdline, position_in_statement, Some(&mut tokens));
    let actual_token_count = tokens.len();

    // Hack: fix autosuggestion by removing prefixing "and"s (fish-shell issue 6249).
    if is_autosuggest {
        let prefixed_supercommand_count = tokens
            .iter()
            .take_while(|token| {
                parser_keywords_is_subcommand(&unescape_keyword(
                    token.type_,
                    token.get_source(cmdline),
                ))
            })
            .count();
        tokens.drain(..prefixed_supercommand_count);
    }

    // Consume variable assignments in tokens strictly before the cursor.
    let var_assignments: Vec<WString> = tokens
        .iter()
        .take_while(|tok| !tok.location_in_or_at_end_of_source_range(cursor_pos))
        .map(|tok| tok.get_source(cmdline))
        .take_while(|source| variable_assignment_equals_pos(source).is_some())
        .map(wstr::to_owned)
        .collect();
    tokens.drain(..var_assignments.len());
    (tokens, var_assignments, actual_token_count)
}

/// Class representing an attempt to compute completions.
pub(super) struct Completer<'ctx, 'parser> {
    /// The operation context for this completion.
    pub(super) ctx: &'ctx mut OperationContext<'parser>,
    /// Flags associated with the completion request.
    pub(super) flags: CompletionRequestOptions,
    /// The output completions.
    pub(super) completions: CompletionReceiver,
    /// Commands which we would have tried to load, if we had a parser.
    needs_load: Vec<WString>,
    /// Table of completions conditions that have already been tested and the corresponding test
    /// results.
    condition_cache: HashMap<WString, bool>,
}

impl<'ctx, 'parser> Completer<'ctx, 'parser> {
    /// A completer of `flags`' kind in the context `ctx`, which bounds how
    /// many completions it makes.
    pub(super) fn new(
        ctx: &'ctx mut OperationContext<'parser>,
        flags: CompletionRequestOptions,
    ) -> Self {
        let expansion_limit = ctx.expansion_limit;
        Self {
            ctx,
            flags,
            completions: CompletionReceiver::new(expansion_limit),
            needs_load: vec![],
            condition_cache: HashMap::new(),
        }
    }

    /// Compute the completions of the end of `cmdline`.
    pub(super) fn perform_for_commandline(&mut self, cmdline: &wstr) {
        // Limit recursion, in case a user-defined completion has cycles, or the completion for "x"
        // wraps "A=B x" (fish-shell issue 3474, fish-shell issue 7344).  No need to do that when
        // there is no parser: this happens only for autosuggestions where we don't evaluate
        // command substitutions or variable assignments.
        if let Some(parser) = self.ctx.maybe_parser() {
            let level = &mut parser.libdata_mut().complete_recursion_level;
            if *level >= MAXIMUM_RECURSION_DEPTH {
                flog!(
                    error,
                    L!("completion reached maximum recursion depth, possible cycle?"),
                );
                return;
            }
            *level += 1;
        }
        self.perform_for_commandline_impl(cmdline);
        if let Some(parser) = self.ctx.maybe_parser() {
            parser.libdata_mut().complete_recursion_level -= 1;
        }
    }

    /// [`Self::perform_for_commandline`] within its recursion's bound.
    fn perform_for_commandline_impl(&mut self, cmdline: &wstr) {
        let cursor_pos = cmdline.len();
        let is_autosuggest = self.flags.autosuggestion();

        // Find the process to operate on. The cursor may be past it (fish-shell issue 1261), so
        // backtrack until we know we're no longer in a space. But the space may actually be part
        // of the argument (fish-shell issue 2477).
        let mut position_in_statement = cursor_pos;
        while position_in_statement > 0 && cmdline.char_at(position_in_statement - 1) == ' ' {
            position_in_statement -= 1;
        }

        let (mut tokens, mut var_assignments, actual_token_count) =
            process_tokens(cmdline, cursor_pos, position_in_statement, is_autosuggest);

        if tokens
            .last()
            .is_some_and(|last_token| last_token.type_ == TokenType::Comment)
        {
            return;
        }
        let effective_cmdline = match tokens.first() {
            Some(first_token) if tokens.len() != actual_token_count => {
                &cmdline[first_token.offset()..]
            }
            _ => cmdline,
        };
        tokens.retain(|tok| tok.type_ != TokenType::Comment);

        // Empty process (cursor is after one of ;, &, |, \n, &&, || modulo whitespace).
        let (Some(cmd_tok), Some((cur_tok, preceding))) = (tokens.first(), tokens.split_last())
        else {
            // Don't autosuggest anything based on the empty string (generalizes fish-shell
            // issue 1631).
            if !is_autosuggest {
                self.complete_cmd(L!(""));
                self.complete_abbr(L!(""));
            }
            return;
        };

        // Since fish does not currently support redirect in command position, we return here.
        if cmd_tok.type_ != TokenType::String || cur_tok.type_ == TokenType::Error {
            return;
        }
        // If we are completing a variable name or a tilde expansion user name, we do that and
        // return. No need for any other completions.
        let current_token = cur_tok.get_source(cmdline);
        if cur_tok.location_in_or_at_end_of_source_range(cursor_pos)
            && (self.try_complete_variable(current_token) || self.try_complete_user(current_token))
        {
            return;
        }

        if cmd_tok.location_in_or_at_end_of_source_range(cursor_pos) {
            self.complete_in_command_position(current_token, cur_tok.is_unterminated_brace);
            return;
        }
        let position = ArgumentPosition::of(
            preceding,
            cur_tok,
            cmdline,
            cursor_pos,
            position_in_statement,
        );

        let (do_file, handle_as_special_cd) = if position.in_redirection {
            (true, false)
        } else {
            let bias = cmdline.len() - effective_cmdline.len();
            let command_range = SourceRange::new(cmd_tok.offset() - bias, cmd_tok.length());
            self.complete_as_argument(
                cmd_tok.get_source(cmdline),
                effective_cmdline,
                command_range,
                &position,
                &mut var_assignments,
            )
        };

        // Maybe apply variable assignments.
        let block = self.apply_var_assignments(&var_assignments);
        if !self.ctx.check_cancel() {
            // This function wants the unescaped string.
            self.complete_param_expand(
                position.current_argument,
                do_file,
                handle_as_special_cd,
                cur_tok.is_unterminated_brace,
            );

            // Lastly mark any completions that appear to already be present in arguments.
            self.mark_completions_duplicating_arguments(cmdline, current_token, &tokens);
        }
        if let Some(block) = block {
            self.ctx.parser().pop_block(block);
        }
    }

    /// Complete `current_token` where it stands as the command: a variable
    /// override's value, or an abbreviation and a command.
    fn complete_in_command_position(&mut self, current_token: &wstr, is_unterminated_brace: bool) {
        if let Some(pos) = variable_assignment_equals_pos(current_token) {
            let first = self.completions.len();
            self.complete_param_expand(
                &current_token[pos + 1..],
                /*do_file=*/ true,
                /*handle_as_special_cd=*/ false,
                is_unterminated_brace,
            );
            for c in &mut self.completions[first..] {
                c.flags.keep_variable_override_prefix = true;
            }
            return;
        }
        // Complete command filename.
        self.complete_abbr(current_token);
        self.complete_cmd(current_token);
    }

    /// Complete the argument at `position` of the command `command` (as
    /// written) by the rules of the command and its wrap chain. Returns
    /// whether files are to be completed too, and whether as `cd`'s.
    fn complete_as_argument(
        &mut self,
        command: &wstr,
        effective_cmdline: &wstr,
        command_range: SourceRange,
        position: &ArgumentPosition<'_>,
        var_assignments: &mut Vec<WString>,
    ) -> (bool, bool) {
        let mut arg_data = CustomArgData::new(var_assignments);
        arg_data.had_ddash = position.had_ddash;
        let mut do_file = false;

        let mut exp_command = command.to_owned();
        let arguments = if expand_command_token(self.ctx, &mut exp_command) {
            unescape_string(position.previous_argument, UnescapeStringStyle::default()).zip(
                unescape_string(
                    position.current_argument,
                    UnescapeStringStyle::Script(UnescapeFlags {
                        incomplete: true,
                        ..Default::default()
                    }),
                ),
            )
        } else {
            None
        };
        if let Some((previous, current)) = arguments {
            arg_data.previous_argument = previous;
            arg_data.current_argument = current;
            // Have to walk over the command and its entire wrap chain. The command
            // itself is visited before any wrap target, so the topmost command with
            // a file completion opinion (--no-files or --force-files) wins.
            self.walk_wrap_chain(
                &exp_command,
                effective_cmdline,
                command_range,
                &mut arg_data,
            );
            do_file = arg_data.file_policy != FileCompletionPolicy::Skip;

            // If we're autosuggesting, and the token is empty, don't do file suggestions.
            if self.flags.autosuggestion() && arg_data.current_argument.is_empty() {
                do_file = false;
            }
        }

        // Hack. If we're cd, handle it specially (fish-shell issue 1059, others).
        let handle_as_special_cd =
            exp_command == "cd" || arg_data.visited_wrapped_commands.contains(L!("cd"));
        (do_file, handle_as_special_cd)
    }

    /// The completions made, taken from the completer.
    pub(super) fn acquire_completions(&mut self) -> Vec<Completion> {
        self.completions.take()
    }

    /// The commands whose completions would have been autoloaded, had the
    /// completer a parser, taken from the completer.
    pub(super) fn acquire_needs_load(&mut self) -> Vec<WString> {
        mem::take(&mut self.needs_load)
    }

    /// Test if the specified script returns zero. The result is cached, so that if multiple completions
    /// use the same condition, it needs only be evaluated once.
    fn condition_test(&mut self, condition: &wstr) -> bool {
        if condition.is_empty() {
            return true;
        }
        let Some(parser) = self.ctx.maybe_parser() else {
            return false;
        };

        let cached_entry = self.condition_cache.get(condition);
        if let Some(&entry) = cached_entry {
            // Use the old value.
            entry
        } else {
            // Compute new value and reinsert it.
            let passed = exec_subshell(
                condition, parser, None, false, /* don't apply exit status */
            )
            .is_ok();
            self.condition_cache.insert(condition.to_owned(), passed);
            passed
        }
    }

    /// Whether every condition of a rule passes ([`Self::condition_test`]).
    fn conditions_test(&mut self, conditions: &[WString]) -> bool {
        conditions.iter().all(|c| self.condition_test(c))
    }

    /// Return the position of the short option that may take the rest of the token as its
    /// parameter. If no such option exists, return the last valid short option in the token.
    fn short_option_pos(&mut self, arg: &wstr, options: &CompletionEntry) -> Option<usize> {
        if arg.len() <= 1 || leading_dash_count(arg) != 1 {
            return None;
        }

        let mut last_option_pos = None;
        for (pos, arg_char) in arg.chars().enumerate().skip(1) {
            let matched = options.iter().find(|o| {
                o.typ == CompleteOptionType::Short
                    && o.option.char_at(0) == arg_char
                    && self.conditions_test(&o.conditions)
            });

            let Some(matched) = matched else {
                // Unrecognized option - stop.
                break;
            };

            last_option_pos = Some(pos);
            if matched.argument_policy.requires_param {
                // The rest of the token is the param.
                break;
            }
        }

        last_option_pos
    }

    /// Copy any strings in `possible_comp` which have the specified prefix to the
    /// completer's completion array. The prefix may contain wildcards. The output
    /// will consist of [`Completion`] structs.
    ///
    /// There are three ways to specify descriptions for each completion. Firstly,
    /// if a description has already been added to the completion, it is _not_
    /// replaced. Secondly, if the `desc_func` function is specified, use it to
    /// determine a dynamic completion. Thirdly, if none of the above are available,
    /// the `desc` string is used as a description.
    ///
    /// - `wc_escaped`: the prefix, possibly containing wildcards. The wildcard should not have
    ///   been unescaped, i.e. '*' should be used for any string, not the `ANY_STRING` character.
    /// - `desc_func`: the function that generates a description for those completions without an
    ///   embedded description
    /// - `possible_comp`: the list of possible completions to iterate over
    /// - `flags`: The flags controlling completion
    /// - `allow_nonliteral_leading_dot`: Additional flag controlling expansion.
    pub(super) fn complete_strings(
        &mut self,
        wc_escaped: &wstr,
        desc_func: &DescriptionFunc,
        possible_comp: &[Completion],
        flags: CompleteFlags,
        allow_nonliteral_leading_dot: bool,
    ) {
        let expand_flags = ExpandFlags {
            allow_nonliteral_leading_dot,
            ..self.expand_flags()
        };
        let mut tmp = wc_escaped.to_owned();
        if !expand_one(
            &mut tmp,
            ExpandFlags {
                skip_wildcards: true,
                ..expand_flags
            },
            self.ctx,
            None,
        ) {
            return;
        }

        let wc = unescape_wildcards(&tmp);
        for comp in possible_comp {
            let comp_str = &comp.completion;
            if !comp_str.is_empty() {
                wildcard_complete(
                    comp_str,
                    &wc,
                    Some(desc_func),
                    Some(&mut self.completions),
                    expand_flags,
                    flags,
                );
            }
        }
    }

    fn expand_flags(&self) -> ExpandFlags {
        ExpandFlags {
            cmdsubst: expand::CmdsubstMode::Fail,
            fuzzy_match: self.flags.fuzzy_match(),
            gen_descriptions: self.flags.descriptions(),
            ..Default::default()
        }
    }

    /// The expansion flags of this request, made for completing: a `~`
    /// the person typed is kept. The sources of the sibling module expand
    /// commands with them.
    pub(super) fn completion_expand_flags(&self) -> ExpandFlags {
        ExpandFlags {
            for_completions: true,
            preserve_home_tildes: true,
            ..self.expand_flags()
        }
    }

    /// Evaluate the argument list (as supplied by `complete -a`) and insert any
    /// return matching completions. Matching is done using `copy_strings_with_prefix`,
    /// meaning the completion may contain wildcards.
    /// Logically, this is not always the right thing to do, but I have yet to come
    /// up with a case where this matters.
    ///
    /// - `str`: The string to complete.
    /// - `args`: The list of option arguments to be evaluated.
    /// - `desc`: Description of the completion
    /// - `flags`: The flags
    fn complete_from_args(&mut self, s: &wstr, args: &wstr, desc: &wstr, flags: CompleteFlags) {
        let is_autosuggest = self.flags.autosuggestion();

        let mut saved_statuses = None;
        let mut scope = None;
        if let Some(parser) = self.ctx.maybe_parser() {
            saved_statuses = Some(parser.last_statuses());
            scope = Some(parser.push_scope(|scope| scope.is_interactive = false));
        }

        let eflags = if is_autosuggest {
            ExpandFlags::FAIL_ON_CMDSUBST
        } else {
            ExpandFlags::default()
        };

        let possible_comp = Parser::expand_argument_list(args, eflags, self.ctx);

        if let (Some(parser), Some(saved_statuses)) = (self.ctx.maybe_parser(), saved_statuses) {
            parser.set_last_statuses(saved_statuses);
        }
        std::mem::drop(scope);

        // Allow leading dots - see fish-shell issue 3707.
        self.complete_strings(
            &escape(s),
            &const_desc(desc),
            &possible_comp,
            flags,
            /* allow_nonliteral_leading_dot=*/ true,
        );
    }

    /// Return whether a command (which may be a command name or a full path)
    /// matches a completion entry key.
    fn command_matches(cmd: &wstr, key: &CompletionEntryKey) -> bool {
        wildcard_match(cmd, &key.name, false)
    }

    /// Return the available completion entry options for a given command.
    /// The command is given both as the `CmdString` (i.e. including path) and the name.
    fn complete_entry_options_for_command(
        cmd_string: &CmdString,
        cmd_name: &wstr,
    ) -> Vec<Arc<CompletionEntry>> {
        lock(&COMPLETION_MAP)
            .iter()
            .filter_map(|(key, completion)| {
                let cmd = if key.is_path {
                    &cmd_string.path
                } else {
                    cmd_name
                };
                if Self::command_matches(cmd, key) {
                    Some(Arc::clone(completion))
                } else {
                    None
                }
            })
            .collect()
    }

    /// Given a command, find completions in `options` for the argument `s` of command `cmd_orig`
    /// with previous option `popt`.
    ///
    /// Returns this command's file completion policy, or an error on completion overflow.
    fn complete_param_for_command_from_options(
        &mut self,
        s: &wstr,
        popt: &wstr,
        options: &CompletionEntry,
        use_switches: bool,
    ) -> Result<FileCompletionPolicy, CompletionOverflow> {
        let short_opt_pos = self.short_option_pos(s, options);
        // We want last_option_requires_param to default to false but distinguish between when
        // a previous completion has set it to false and when it has its default value.
        let mut last_option_requires_param = None;

        let mut file_policy = FileCompletionPolicy::Inherit;
        if use_switches {
            // Whether this token has been claimed as the argument to a specific switch.
            let (token_claimed, policy) = if s.char_at(0) == '-' {
                self.complete_argument_in_switch_token(
                    s,
                    options,
                    short_opt_pos,
                    &mut last_option_requires_param,
                )
            } else if popt.char_at(0) == '-' {
                self.complete_argument_after_switch(s, popt, options)
            } else {
                (false, FileCompletionPolicy::Inherit)
            };
            file_policy = policy;
            if token_claimed {
                return Ok(file_policy);
            }
        }

        // Try completing both options and positional arguments.
        // Set a default value for last_option_requires_param only if one hasn't been set
        let last_option_requires_param = last_option_requires_param.unwrap_or(false);

        // Now we try to complete an option itself
        for o in options {
            // If this entry is for the base command, check if any of the arguments match.
            if !self.conditions_test(&o.conditions) {
                continue;
            }
            if o.option.is_empty() {
                file_policy = file_policy.max(o.argument_policy.files);
                self.complete_from_args(s, &o.comp, &o.desc, o.flags);
            }

            if !use_switches || s.is_empty() {
                continue;
            }

            match o.typ {
                CompleteOptionType::Short
                    if Self::short_switch_completes(
                        s,
                        o,
                        short_opt_pos,
                        last_option_requires_param,
                    ) =>
                {
                    // Append a short-style option
                    self.completions
                        .add(Completion::with_desc(o.option.clone(), o.desc.clone()))?;
                }
                CompleteOptionType::SingleLong | CompleteOptionType::DoubleLong => {
                    self.complete_long_switch(s, o)?;
                }
                CompleteOptionType::ArgsOnly | CompleteOptionType::Short => {}
            }
        }
        Ok(file_policy)
    }

    /// Complete the argument written in the switch token `s` itself
    /// (`--color=auto`, `-I/usr/include`). Returns whether a switch that
    /// requires its argument claimed the token, and the file policy of the
    /// switches that matched.
    fn complete_argument_in_switch_token(
        &mut self,
        s: &wstr,
        options: &CompletionEntry,
        short_opt_pos: Option<usize>,
        last_option_requires_param: &mut Option<bool>,
    ) -> (bool, FileCompletionPolicy) {
        let mut token_claimed = false;
        let mut file_policy = FileCompletionPolicy::Inherit;
        for o in options {
            let arg_offset = if o.typ == CompleteOptionType::Short {
                let Some(short_opt_pos) = short_opt_pos else {
                    continue;
                };
                if o.option.char_at(0) != s.char_at(short_opt_pos) {
                    continue;
                }
                Some(short_opt_pos + 1)
            } else {
                param_match2(o, s)
            };

            if !self.conditions_test(&o.conditions) {
                continue;
            }
            if o.typ == CompleteOptionType::Short {
                // Only override a true last_option_requires_param value with a false
                // one
                *last_option_requires_param.get_or_insert(o.argument_policy.requires_param) &=
                    o.argument_policy.requires_param;
            }
            if let Some(arg_offset) = arg_offset {
                token_claimed |= o.argument_policy.requires_param;
                file_policy = file_policy.max(o.argument_policy.files);
                let (arg_prefix, arg) = s.split_once(arg_offset);
                let first_new = self.completions.len();
                self.complete_from_args(arg, &o.comp, &o.desc, o.flags);
                for completion in &mut self.completions[first_new..] {
                    completion.prepend_token_prefix(arg_prefix);
                }
            }
        }
        (token_claimed, file_policy)
    }

    /// Complete `s` as the argument of the switch `popt` before it. Returns
    /// whether a switch that requires its argument claimed the token, and
    /// the file policy of the switches that matched.
    fn complete_argument_after_switch(
        &mut self,
        s: &wstr,
        popt: &wstr,
        options: &CompletionEntry,
    ) -> (bool, FileCompletionPolicy) {
        let mut token_claimed = false;
        let mut file_policy = FileCompletionPolicy::Inherit;
        // Set to true if we found a matching old-style switch.
        // Here we are testing the previous argument,
        // to see how we should complete the current argument
        let mut old_style_match = false;

        // If we are using old style long options, check for them first.
        for o in options {
            if o.typ == CompleteOptionType::SingleLong
                && param_match(o, popt)
                && self.conditions_test(&o.conditions)
            {
                old_style_match = true;
                token_claimed |= o.argument_policy.requires_param;
                file_policy = file_policy.max(o.argument_policy.files);
                self.complete_from_args(s, &o.comp, &o.desc, o.flags);
            }
        }
        if old_style_match {
            return (token_claimed, file_policy);
        }

        // No old style option matched, or we are not using old style options. We check if
        // any short (or gnu style) options do.
        let prev_short_opt_pos = self.short_option_pos(popt, options);
        for o in options {
            // Gnu-style options with _optional_ arguments must be specified as a single
            // token, so that it can be differed from a regular argument.
            // Here we are testing the previous argument for a GNU-style match,
            // to see how we should complete the current argument
            if !o.argument_policy.requires_param {
                continue;
            }

            let r#match = match o.typ {
                CompleteOptionType::Short => prev_short_opt_pos.is_some_and(|position| {
                    position + 1 == popt.len() && o.option.char_at(0) == popt.char_at(position)
                }),
                CompleteOptionType::DoubleLong => param_match(o, popt),
                CompleteOptionType::ArgsOnly | CompleteOptionType::SingleLong => false,
            };
            if r#match && self.conditions_test(&o.conditions) {
                token_claimed = true;
                file_policy = file_policy.max(o.argument_policy.files);
                self.complete_from_args(s, &o.comp, &o.desc, o.flags);
            }
        }
        (token_claimed, file_policy)
    }

    /// Whether the short switch `o` completes the switch token `s`: after
    /// the token's last short switch, where that takes no argument and `o`
    /// is not already in it, or after a lone `-`.
    fn short_switch_completes(
        s: &wstr,
        o: &CompleteEntryOpt,
        short_opt_pos: Option<usize>,
        last_option_requires_param: bool,
    ) -> bool {
        match short_opt_pos {
            // Only complete when the last short option has no parameter yet, and it does not
            // require one, and the option is not already there.
            Some(short_opt_pos) => {
                short_opt_pos + 1 == s.len()
                    && !last_option_requires_param
                    && !s.contains(o.option.char_at(0))
            }
            // str has no short option at all (but perhaps it is the prefix of a single long
            // option). Only complete short options if there is no character after the dash.
            None => s == L!("-"),
        }
    }

    /// Complete the long switch `o` (`-foo` or `--foo`) where the token `s`
    /// begins with a dash and matches it.
    fn complete_long_switch(
        &mut self,
        s: &wstr,
        o: &CompleteEntryOpt,
    ) -> Result<(), CompletionOverflow> {
        let whole_opt = L!("-").repeat(o.expected_dash_count()) + o.option.as_utfstr();
        if whole_opt.len() < s.len() || !s.starts_with("-") {
            return Ok(());
        }
        let anchor_start = !self.flags.fuzzy_match();
        let Some(r#match) = string_fuzzy_match_string(s, &whole_opt, anchor_start) else {
            return Ok(());
        };

        let offset = if r#match.requires_full_replacement() {
            0
        } else {
            s.len()
        };
        let completion = whole_opt.slice_from(offset);

        // does this switch have any known arguments
        let has_arg = !o.comp.is_empty();
        // does this switch _require_ an argument
        let req_arg = o.argument_policy.requires_param;

        if o.typ == CompleteOptionType::DoubleLong && (has_arg && !req_arg) {
            // Optional arguments to a switch can only be handled using the '=', so we add it as
            // a completion. By default we avoid using '=' and instead rely on '--switch
            // switch-arg', since it is more commonly supported by homebrew getopt-like
            // functions.
            let completion = sprintf!("%s=", completion);

            // Append a long-style option with a mandatory trailing equal sign
            self.completions.add(Completion::new(
                completion,
                o.desc.clone(),
                r#match,
                CompleteFlags::NO_SPACE,
            ))?;
        }

        // Append a long-style option
        self.completions.add(Completion::new(
            completion.to_owned(),
            o.desc.clone(),
            r#match,
            CompleteFlags::default(),
        ))
    }

    /// Given a command, find completions for the argument `s` of command `cmd_orig`
    /// with previous option `popt`.
    ///
    /// Returns this command's file completion policy.
    /// On completion overflow this returns an error.
    ///
    /// Examples in format (cmd, popt, str):
    ///
    /// ```text
    /// echo hello world <tab> -> ("echo", "world", "")
    /// echo hello world<tab> -> ("echo", "hello", "world")
    /// ```
    fn complete_param_for_command(
        &mut self,
        cmd_orig: &wstr,
        popt: &wstr,
        s: &wstr,
        use_switches: bool,
    ) -> Result<FileCompletionPolicy, CompletionOverflow> {
        let mut file_policy = FileCompletionPolicy::Inherit;

        let cmd_string = CmdString::new(cmd_orig, self.ctx.vars());
        let cmd_name = cmd_string.basename(cmd_orig);

        let cmd_exists = builtin_exists(cmd_name) || function::exists_no_autoload(cmd_name) || {
            // Even if the command is given as absolute path, use the basename, since
            // that's the prerequisite for the completion script to use it.
            path_get_path(cmd_name, self.ctx.vars()).is_some()
        };
        if !cmd_exists {
            // Do not load custom completions if the command does not exist
            // This prevents errors caused during the execution of completion providers for
            // tools that do not exist. Applies to both manual completions ("cm<TAB>", "cmd <TAB>")
            // and automatic completions ("gi" autosuggestion provider -> git)
            flog!(complete, "Skipping completions for non-existent command");
        } else if let Some(parser) = self.ctx.maybe_parser() {
            complete_load(cmd_name, parser);
        } else if !lock(&COMPLETION_AUTOLOADER).has_attempted_autoload(cmd_name) {
            self.needs_load.push(cmd_name.to_owned());
        }

        // Make a list of lists of all options that we care about.
        let all_options: Vec<Arc<CompletionEntry>> =
            Self::complete_entry_options_for_command(&cmd_string, cmd_name);

        // Now release the lock and test each option that we captured above. We have to do this outside
        // the lock because callouts (like the condition) may add or remove completions. See
        // fish-shell issue 2.
        for options in all_options {
            let fp =
                self.complete_param_for_command_from_options(s, popt, &options, use_switches)?;
            file_policy = file_policy.max(fp);
        }

        Ok(file_policy)
    }

    /// Perform generic (not command-specific) expansions on the specified string.
    fn complete_param_expand(
        &mut self,
        s: &wstr,
        do_file: bool,
        handle_as_special_cd: bool,
        is_unterminated_brace: bool,
    ) {
        if self.ctx.check_cancel() {
            return;
        }
        let mut flags = self.completion_expand_flags();
        if !do_file {
            flags.skip_wildcards = true;
        }
        if is_unterminated_brace {
            flags.no_space_for_unclosed_brace = true;
        }

        if handle_as_special_cd && do_file {
            flags.path_filter = Some(PathFilter::Directory {
                for_cd_argument: Some(ForCdArgument {
                    for_autosuggestion: self.flags.autosuggestion(),
                }),
            });
        }

        assert!(!self.flags.autosuggestion() || !flags.gen_descriptions);
        // Squelch file descriptions per fish-shell issue 254.
        if do_file {
            flags.gen_descriptions = false;
        }

        // Expand words separated by '=' separately, unless '=' is escaped or quoted.
        // We have the following cases:
        //
        // --foo=bar => expand just bar
        // -foo=bar => expand just bar
        // foo=bar => expand the whole thing, and also just bar
        //
        // We also support colon separator (fish-shell issue 2178). If there's more than one,
        // prefer the last one.
        let sep_index = if get_quote(s).is_some() {
            None
        } else {
            let mut end = s.len();
            loop {
                match s[..end].chars().rposition(|c| c == '=' || c == ':') {
                    Some(pos) => {
                        if !is_backslashed(s, pos) {
                            break Some(pos);
                        }
                        end = pos;
                    }
                    None => break None,
                }
            }
        };
        let complete_from_start = sep_index.is_none() || !string_prefixes_string(L!("-"), s);

        let first_from_start = self.completions.len();
        if complete_from_start {
            let mut flags = flags;
            // Don't do fuzzy matching for files if the string begins with a dash (fish-shell
            // issue 568). We could consider relaxing this if there was a preceding double-dash
            // argument.
            if string_prefixes_string(L!("-"), s) {
                flags.fuzzy_match = false;
            }

            if expand_to_receiver(s.to_owned(), &mut self.completions, flags, self.ctx, None)
                .failed()
            {
                flogf!(complete, "Error while expanding string '%s'", s);
            }
            Self::escape_opening_brackets(&mut self.completions[first_from_start..], s);
        }

        let Some(sep_index) = sep_index else {
            return;
        };

        let sep_string = s.slice_from(sep_index + 1);
        let mut local_completions = Vec::new();
        if expand_string(
            sep_string.to_owned(),
            &mut local_completions,
            flags,
            self.ctx,
            None,
        )
        .failed()
        {
            flogf!(complete, "Error while expanding string '%s'", sep_string);
        }

        Self::escape_opening_brackets(&mut local_completions, s);
        // Any COMPLETE_REPLACES_TOKEN will also stomp the separator. We need to "repair" them by
        // inserting our separator and prefix.
        let prefix_with_sep = s.as_char_slice()[..=sep_index].into();
        for comp in &mut local_completions {
            comp.prepend_token_prefix(prefix_with_sep);
            comp.r#match.from_separator = true;
        }
        _ = self.completions.extend(local_completions);
    }

    /// If we have variable assignments, attempt to apply them in our parser. As soon as the return
    /// value goes out of scope, the variables will be removed from the parser.
    fn apply_var_assignments<T: AsRef<wstr>>(&mut self, var_assignments: &[T]) -> Option<BlockId> {
        if !self.ctx.has_parser() || var_assignments.is_empty() {
            return None;
        }

        // clone of parse_execution_context_t::apply_variable_assignments.
        // Crucially do NOT expand subcommands:
        //   VAR=(launch_missiles) cmd<tab>
        // should not launch missiles.
        // Note we also do NOT send --on-variable events.
        let expand_flags = ExpandFlags::FAIL_ON_CMDSUBST;
        let block = self
            .ctx
            .parser()
            .push_block(Block::variable_assignment_block());
        // Every assignment was taken for its equals sign.
        let assignments = var_assignments.iter().filter_map(|var_assign| {
            let var_assign: &wstr = var_assign.as_ref();
            variable_assignment_equals_pos(var_assign).map(|equals_pos| (var_assign, equals_pos))
        });
        for (var_assign, equals_pos) in assignments {
            let variable_name = var_assign.as_char_slice()[..equals_pos].into();
            let expression = var_assign.slice_from(equals_pos + 1);

            let mut expression_expanded = Vec::new();
            let expand_ret = expand_string(
                expression.to_owned(),
                &mut expression_expanded,
                expand_flags,
                self.ctx,
                None,
            );
            // If expansion succeeds, set the value; if it fails (e.g. it has a cmdsub) set an empty
            // value anyways.
            let vals = if expand_ret.result == ExpandResultCode::Ok {
                expression_expanded
                    .into_iter()
                    .map(|c| c.completion)
                    .collect()
            } else {
                Vec::new()
            };
            let set_result = self.ctx.parser().set_var(
                variable_name,
                ParserEnvSetMode::new(EnvMode::LOCAL_EXPORTED),
                vals,
            );
            if set_result != EnvStackSetResult::Ok {
                self.ctx.parser().pop_block(block);
                return None;
            }
            if self.ctx.check_cancel() {
                break;
            }
        }

        Some(block)
    }

    /// Complete a command by invoking user-specified completions.
    fn complete_custom(&mut self, cmd: &wstr, cmdline: &wstr, ad: &mut CustomArgData) {
        if self.ctx.check_cancel() {
            return;
        }

        let is_autosuggest = self.flags.autosuggestion();
        // Perhaps set a transient commandline so that custom completions
        // builtin_commandline will refer to the wrapped command. But not if
        // we're doing autosuggestions.
        let _remove_transient = (!is_autosuggest).then(|| {
            self.ctx
                .parser()
                .libdata()
                .transient_commandline
                .scoped_replace(Some(cmdline.to_owned()))
        });

        // Maybe apply variable assignments.
        let block = self.apply_var_assignments(ad.var_assignments);
        if !self.ctx.check_cancel() {
            // Invoke any custom completions for this command.
            // Ignore overflow errors.
            let file_policy = self
                .complete_param_for_command(
                    cmd,
                    &ad.previous_argument,
                    &ad.current_argument,
                    !ad.had_ddash,
                )
                .unwrap_or_default();
            // Across the wrap chain, the topmost command with an opinion wins.
            if ad.file_policy == FileCompletionPolicy::Inherit {
                ad.file_policy = file_policy;
            }
        }
        if let Some(block) = block {
            self.ctx.parser().pop_block(block);
        }
    }

    /// Invoke command-specific completions given by `ad`.
    /// Then, for each target wrapped by the given command, update the command
    /// line with that target and invoke this recursively.
    /// The command whose completions to use is given by `cmd`. The full command line is given by
    /// `cmdline` and the command's range in it is given by `cmdrange`. Note: the command range
    /// may have a different length than the command itself, because the command is unescaped (i.e.
    /// quotes removed).
    fn walk_wrap_chain(
        &mut self,
        cmd: &wstr,
        cmdline: &wstr,
        cmdrange: SourceRange,
        ad: &mut CustomArgData,
    ) {
        // Limit our recursion depth. This prevents cycles in the wrap chain graph from overflowing.
        if ad.wrap_depth > MAXIMUM_WRAP_DEPTH {
            return;
        }
        if self.ctx.check_cancel() {
            return;
        }

        // Extract command from the command line and invoke the receiver with it.
        self.complete_custom(cmd, cmdline, ad);

        let targets = complete_get_wrap_targets(cmd);
        let wrap_depth = ad.wrap_depth;
        let mut ad = ScopeGuard::new(ad, |ad| ad.wrap_depth = wrap_depth);
        ad.wrap_depth += 1;

        for wt in targets {
            // We may append to the variable assignment list; ensure we restore it.
            let saved_var_count = ad.var_assignments.len();
            let mut ad = ScopeGuard::new(&mut ad, |ad| {
                assert!(
                    ad.var_assignments.len() >= saved_var_count,
                    "Should not delete var assignments"
                );
                ad.var_assignments.truncate(saved_var_count);
            });

            // Separate the wrap target into any variable assignments VAR=... and the command itself.
            let mut wrapped_command = None;
            let mut wrapped_command_offset_in_wt = None;
            let tokenizer = Tokenizer::new(&wt, TokFlags::default());
            for tok in tokenizer {
                let mut tok_src = tok.get_source(&wt).to_owned();
                if variable_assignment_equals_pos(&tok_src).is_some() {
                    ad.var_assignments.push(tok_src);
                } else {
                    expand_command_token(self.ctx, &mut tok_src);

                    wrapped_command_offset_in_wt = Some(tok.offset());
                    wrapped_command = Some(tok_src);

                    break;
                }
            }

            // Skip this wrapped command if empty, or if we've seen it before.
            let Some((wrapped_command, wrapped_command_offset_in_wt)) =
                Option::zip(wrapped_command, wrapped_command_offset_in_wt)
            else {
                continue;
            };

            if !ad.visited_wrapped_commands.insert(wrapped_command.clone()) {
                continue;
            }

            // Construct a fake command line containing the wrap target.
            // widestring-rs issue 37
            // (<https://github.com/starkat99/widestring-rs/issues/37>)
            let mut faux_commandline = cmdline.as_char_slice().to_vec();
            faux_commandline.splice(std::ops::Range::from(cmdrange), wt.chars());
            let faux_commandline = WString::from(faux_commandline);

            // Recurse with our new command and command line.
            let faux_source_range = SourceRange::new(
                cmdrange.start() + wrapped_command_offset_in_wt,
                wrapped_command.len(),
            );
            self.walk_wrap_chain(
                &wrapped_command,
                &faux_commandline,
                faux_source_range,
                ***ad,
            );
        }
    }

    /// If the argument contains a '[' typed by the user, completion by appending to the argument might
    /// produce an invalid token (fish-shell issue 5831).
    ///
    /// Check if there is any unescaped, unquoted '['; if yes, make the completions replace the entire
    /// argument instead of appending, so '[' will be escaped.
    fn escape_opening_brackets(completions: &mut [Completion], argument: &wstr) {
        let mut have_unquoted_unescaped_bracket = false;
        let mut quote = None;
        let mut escaped = false;
        for c in argument.chars() {
            have_unquoted_unescaped_bracket |= c == '[' && quote.is_none() && !escaped;
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '\'' || c == '"' {
                if quote == Some(c) {
                    // Closing a quote.
                    quote = None;
                } else if quote.is_none() {
                    // Opening a quote.
                    quote = Some(c);
                }
            }
        }
        if !have_unquoted_unescaped_bracket {
            return;
        }

        // Since completion_apply_to_command_line will escape the completion, we need to provide an
        // unescaped version.
        let Some(unescaped_argument) = unescape_string(
            argument,
            UnescapeStringStyle::Script(UnescapeFlags {
                incomplete: true,
                ..Default::default()
            }),
        ) else {
            return;
        };
        for comp in completions {
            if !comp.set_replaces_token() {
                continue;
            }

            // We are grafting a completion that is expected to be escaped later. This will break
            // if the original completion doesn't want escaping.  Happily, this is only the case
            // for username completion and variable name completion. They shouldn't end up here
            // anyway because they won't contain '['.
            if comp.flags.wants_escaping() {
                comp.flags.dont_escape_tildes(); // See fish-shell issue 9073.
            } else {
                flog!(warning, "unexpected completion flag");
            }
            comp.completion.insert_utfstr(0, &unescaped_argument);
        }
    }

    /// Set the `DUPLICATES_ARG` flag in any completion that duplicates an argument.
    fn mark_completions_duplicating_arguments(&mut self, cmd: &wstr, prefix: &wstr, args: &[Tok]) {
        // Get all the arguments, unescaped, into an array that we're going to bsearch.
        let mut arg_strs: Vec<_> = args
            .iter()
            .map(|arg| arg.get_source(cmd))
            .filter_map(|argstr| unescape_string(argstr, UnescapeStringStyle::default()))
            .collect();
        arg_strs.sort();

        let mut comp_str;
        for comp in self.completions.as_list_mut() {
            comp_str = comp.completion.clone();
            if !comp.replaces_token() {
                comp_str.insert_utfstr(0, prefix);
            }
            if arg_strs.binary_search(&comp_str).is_ok() {
                comp.flags.duplicates_argument = true;
            }
        }
    }
}

/// A command as found: its path, and where its name begins in it.
struct CmdString {
    /// The command's path as `$PATH` finds it, made absolute; the command
    /// as written where it is not found.
    path: WString,
    /// The position of the path's last `/`, if it has one.
    path_last_slash_pos: Option<usize>,
}

impl CmdString {
    /// Find the full path and commandname from a command string `cmd_orig`.
    fn new(cmd_orig: &wstr, vars: &dyn Environment) -> Self {
        let path_result = path_try_get_path(cmd_orig, vars);
        let found = path_result.error.is_none();
        let mut path = path_result.path;
        // Resolve commands that use relative paths because we compare full paths with "complete -p".
        if found && !path.is_empty() && path.as_char_slice().first() != Some(&'/') {
            path = wrealpath(&path).unwrap_or(path);
        }

        // Make sure the path is not included in the command.
        let path_last_slash_pos = path.chars().rposition(|c| c == '/');

        Self {
            path,
            path_last_slash_pos,
        }
    }

    /// The command's name: the last component of its path where it was
    /// found, else `cmd_orig` as written.
    fn basename<'a>(&'a self, cmd_orig: &'a wstr) -> &'a wstr {
        self.path_last_slash_pos
            .map_or(cmd_orig, |path_last_slash_pos| {
                self.path.slice_from(path_last_slash_pos + 1)
            })
    }
}

/// How many dashes `s` begins with.
fn leading_dash_count(s: &wstr) -> usize {
    s.chars().take_while(|&c| c == '-').count()
}

/// Whether `optstr` is the option of the rule `rule`, with its dashes.
fn param_match(rule: &CompleteEntryOpt, optstr: &wstr) -> bool {
    let dashes = leading_dash_count(optstr);
    rule.typ != CompleteOptionType::ArgsOnly
        && dashes == rule.expected_dash_count()
        && rule.option == optstr[dashes..]
}

/// Test if a string is an option with an argument, like --color=auto or -std=c++26.
/// Short options are handled by the caller.
fn param_match2(rule: &CompleteEntryOpt, optstr: &wstr) -> Option<usize> {
    // We may get a rule with no options if it's just arguments.
    if rule.option.is_empty() {
        return None;
    }

    // Verify leading dashes.
    let mut cursor = leading_dash_count(optstr);
    if cursor != rule.expected_dash_count() {
        return None;
    }

    // Verify options match.
    if !optstr.slice_from(cursor).starts_with(&rule.option) {
        return None;
    }
    cursor += rule.option.len();

    // Short options are like -DNDEBUG. Long options are like --color=auto. So check for an equal
    // sign for long options.
    if optstr.char_at(cursor) != '=' {
        return None;
    }
    cursor += 1;
    Some(cursor)
}

/// Expand the command token `cmd_tok` in place, without running anything;
/// returns whether it expanded to one word.
fn expand_command_token(ctx: &mut OperationContext<'_>, cmd_tok: &mut WString) -> bool {
    // TODO: we give up if the first token expands to more than one argument. We could handle
    // that case by propagating arguments.
    // Also we could expand wildcards.
    expand_one(cmd_tok, ExpandFlags::NO_IO, ctx, None)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::HashMap;
    use std::rc::Rc;

    use atomos_aosh_widestring::str2wcstring;

    use super::MAXIMUM_WRAP_DEPTH;
    use crate::abbrs::{self, Abbreviation, with_abbrs_mut};
    use crate::common::PROGRAM_NAME;
    use crate::complete::{
        ArgumentPolicy, CompleteFlags, CompleteOptionType, Completion, CompletionRequestOptions,
        FileCompletionPolicy, ReplacementScope, WantsSuffix, WillReplaceToken, complete,
        complete_add, complete_add_wrapper, complete_remove_all, complete_remove_wrapper,
        sort_and_prioritise,
    };
    use crate::env::{EnvMode, EnvSetMode, Environment as _};
    use crate::history::{History, history_id};
    use crate::io::IoChain;
    use crate::operation_context::{
        EXPANSION_LIMIT_BACKGROUND, EXPANSION_LIMIT_DEFAULT, OperationContext, no_cancel,
    };
    use crate::parser::{Parser, ParserEnvSetMode};
    use crate::prelude::*;
    use crate::reader::completion_apply_to_command_line;
    use crate::tests::prelude::*;

    /// No completion's text.
    const NONE: [&str; 0] = [];

    /// A person's Tab.
    const TAB: CompletionRequestOptions = CompletionRequestOptions::Completion;

    /// An autosuggestion.
    const SUGGESTION: CompletionRequestOptions = CompletionRequestOptions::Autosuggestion;

    /// A context of `parser` whose `$PWD` is the tests' working directory,
    /// which file completions are relative to.
    fn foreground_here(parser: &mut Parser) -> OperationContext<'_> {
        parser.vars().set_pwd_from_getcwd();
        OperationContext::foreground(parser, Box::new(no_cancel), EXPANSION_LIMIT_DEFAULT)
    }

    /// Give the test what aosh's start gives the Shell, which the data
    /// directory's completion files rely on: the program's name (aosh's
    /// `main`), and `$IFS` (`env_init`), which splits a command
    /// substitution's output into lines.
    fn as_aosh_starts(parser: &mut Parser) {
        _ = PROGRAM_NAME.set(L!("aosh"));
        parser.set_one(
            L!("IFS"),
            ParserEnvSetMode::new(EnvMode::LOCAL),
            L!("\n \t").to_owned(),
        );
    }

    /// The completions of `cmdline` as the completer makes them, unsorted.
    fn completions_of(
        ctx: &mut OperationContext<'_>,
        cmdline: &str,
        flags: CompletionRequestOptions,
    ) -> Vec<Completion> {
        complete(&str2wcstring(cmdline), flags, ctx).0
    }

    /// The texts of the completions of `cmdline` as the completer makes
    /// them, unsorted.
    fn texts_of(
        ctx: &mut OperationContext<'_>,
        cmdline: &str,
        flags: CompletionRequestOptions,
    ) -> Vec<String> {
        texts(&completions_of(ctx, cmdline, flags))
    }

    /// The texts of the completions of `cmdline`, ranked and sorted as the
    /// pager shows them.
    fn ranked_texts_of(
        ctx: &mut OperationContext<'_>,
        cmdline: &str,
        flags: CompletionRequestOptions,
    ) -> Vec<String> {
        let mut completions = completions_of(ctx, cmdline, flags);
        sort_and_prioritise(&mut completions, flags);
        texts(&completions)
    }

    /// The completions' texts, in their order.
    fn texts(completions: &[Completion]) -> Vec<String> {
        completions
            .iter()
            .map(|completion| completion.completion.to_string())
            .collect()
    }

    /// The variables of the variable tests, `$SOMEDIR` naming a directory.
    fn variables() -> PwdEnvironment {
        let names = [
            "Foo1", "Foo2", "Foo3", "Bar1", "Bar2", "Bar3", "alpha", "ALPHA!", "gamma1", "GAMMA2",
            "SOMEVAR",
        ];
        let mut vars: HashMap<WString, WString> = names
            .into_iter()
            .map(|name| (WString::from(name), WString::new()))
            .collect();
        vars.insert(WString::from("SOMEDIR"), WString::from("/"));
        PwdEnvironment {
            parent: TestEnvironment { vars },
        }
    }

    /// The files of the file tests, under `test/complete_test` of the
    /// tests' directory: made again, whatever an earlier run left.
    fn make_complete_test_tree() {
        let root = "test/complete_test";
        _ = std::fs::remove_dir_all(root);
        for directory in ["cwd-for-colon", "foo1", "foo2", "foo3"] {
            std::fs::create_dir_all(format!("{root}/{directory}")).unwrap();
        }
        for file in [
            "has space",
            "bracket[abc]",
            r"gnarlybracket\[abc]",
            "colon:TTestWithColon",
            "cwd-for-colon/test-file-in-cwd",
            "equal=abc",
        ] {
            std::fs::write(format!("{root}/{file}"), []).unwrap();
        }
        // An executable written by a process of its own, `sh`, which the
        // Shell starts, never through a descriptor of this one: a fork
        // another test thread makes would keep it open for writing
        // (CONTRIBUTING §5d rule 36).
        let mut parser = TestParser::new();
        parser.eval(
            &str2wcstring(format!(
                "command sh -c 'printf \"#!/bin/sh\" > \"$1\" && chmod 700 \"$1\"' sh {root}/testfile"
            )),
            &IoChain::new(),
        );
        assert_eq!(parser.last_status(), 0, "sh wrote {root}/testfile");
    }

    /// A rule of `command` as `complete` adds it.
    #[expect(
        clippy::too_many_arguments,
        reason = "one argument per part of a rule, as complete_add takes them"
    )]
    fn rule(
        command: &str,
        option: &str,
        typ: CompleteOptionType,
        files: FileCompletionPolicy,
        requires_param: bool,
        conditions: &[&str],
        arguments: &str,
        description: &str,
    ) {
        complete_add(
            WString::from(command),
            false,
            WString::from(option),
            typ,
            ArgumentPolicy {
                files,
                requires_param,
            },
            conditions
                .iter()
                .map(|&condition| WString::from(condition))
                .collect(),
            WString::from(arguments),
            WString::from(description),
            CompleteFlags::default(),
        );
    }

    /// Verifies: REQ-SHELL-52. Technique: partition. Oracle: specification.
    #[test]
    fn variable_names_complete_after_a_dollar_in_smart_case() {
        let _serial = serial();
        test_init();
        let vars = variables();
        let TestParser { ref mut parser, .. } = TestParser::new();
        let ctx = &mut OperationContext::test_only_foreground(parser, &vars, Box::new(no_cancel));

        assert_eq!(
            ranked_texts_of(ctx, "$", TAB),
            [
                "alpha", "ALPHA!", "Bar1", "Bar2", "Bar3", "Foo1", "Foo2", "Foo3", "gamma1",
                "GAMMA2", "PWD", "SOMEDIR", "SOMEVAR",
            ]
        );
        // A lower-case token matches both cases, the other case replacing the token.
        assert_eq!(ranked_texts_of(ctx, "$a", TAB), ["$ALPHA!", "lpha"]);
        assert_eq!(ranked_texts_of(ctx, "$F", TAB), ["oo1", "oo2", "oo3"]);
        // A substring is matched for a person's Tab, never for an autosuggestion.
        assert_eq!(ranked_texts_of(ctx, "$1", SUGGESTION), NONE);
        assert_eq!(
            ranked_texts_of(ctx, "$1", TAB),
            ["$Bar1", "$Foo1", "$gamma1"]
        );
        // An empty name is completed by Tab alone.
        assert_eq!(texts_of(ctx, "echo $", SUGGESTION), NONE);
        let described = completions_of(ctx, "echo $SOMEV", TAB);
        assert_eq!(texts(&described), ["AR"]);
        assert!(
            described[0]
                .description
                .to_string()
                .starts_with("Variable: ")
        );
        // No name is completed in single quotes, or after an escaped dollar (fish-shell
        // issue 1023).
        assert_eq!(texts_of(ctx, "echo '$Foo", TAB), NONE);
        assert_eq!(texts_of(ctx, "echo \\$Foo", TAB), NONE);
        // Double quotes keep expansion.
        assert_eq!(texts_of(ctx, "echo \"$Foo1", TAB), [""]);
        // A quote of the other kind inside quotes is a plain character, and a
        // closed quote ends its quoting.
        assert_eq!(texts_of(ctx, "echo \"it's $Foo1", TAB), [""]);
        assert_eq!(texts_of(ctx, "echo '\"'$Foo1", TAB), [""]);
        assert_eq!(texts_of(ctx, "echo \"a\"$Foo1", TAB), [""]);
    }

    /// Verifies: REQ-SHELL-52. Technique: partition. Oracle: specification.
    #[test]
    fn files_complete_inside_command_substitutions_and_after_escaped_spaces() {
        let _serial = serial();
        test_init();
        make_complete_test_tree();
        let vars = variables();
        let TestParser { ref mut parser, .. } = TestParser::new();
        as_aosh_starts(parser);
        let ctx = &mut OperationContext::test_only_foreground(parser, &vars, Box::new(no_cancel));

        for cmdline in [
            "echo (test/complete_test/testfil",
            "echo (ls test/complete_test/testfil",
        ] {
            assert_eq!(texts_of(ctx, cmdline, TAB), ["e"], "{cmdline}");
        }
        // Completing after spaces - see fish-shell issue 2447
        assert_eq!(
            texts_of(ctx, "echo (ls test/complete_test/has\\ ", TAB),
            ["space"]
        );
        // After `command`, the data directory's `command.fish` completes the
        // subcommand (`__fish_complete_subcommand`, `complete -C`), which
        // finds `ls` by the Shell's own `$PATH`.
        let ctx = &mut foreground_here(parser);
        assert_eq!(
            texts_of(ctx, "echo (command ls test/complete_test/testfil", TAB),
            ["e"]
        );
    }

    /// Verifies: REQ-SHELL-52. Technique: partition. Oracle: specification.
    #[test]
    fn a_redirection_s_target_completes_as_a_file() {
        let _serial = serial();
        test_init();
        make_complete_test_tree();
        let vars = variables();
        let TestParser {
            ref mut parser,
            ref mut pushed_dirs,
        } = TestParser::new();
        let ctx = &mut OperationContext::test_only_foreground(parser, &vars, Box::new(no_cancel));

        // A redirection's target is a file, as an argument's is.
        assert_eq!(
            texts_of(ctx, "echo sup > test/complete_test/te", SUGGESTION),
            ["stfile"]
        );
        assert_eq!(
            texts_of(ctx, "cat test/complete_test/te", SUGGESTION),
            ["stfile"]
        );
        // Right after the redirection, every file of the directory.
        ctx.parser().pushd(pushed_dirs, "test/complete_test");
        let targets = texts_of(ctx, "echo sup > ", TAB);
        assert!(targets.contains(&"testfile".to_owned()), "{targets:?}");
        ctx.parser().popd(pushed_dirs);
    }

    /// Verifies: REQ-SHELL-52. Technique: partition. Oracle: specification.
    #[test]
    fn an_empty_statement_completes_commands_and_abbreviations_by_tab_alone() {
        let _serial = serial();
        test_init();
        let TestParser { ref mut parser, .. } = TestParser::new();
        parser.eval(L!("function aoshm5emptyline; end"), &IoChain::new());
        parser.eval(
            L!("abbr --add aoshm5regex --regex 'aoshm5re.*' expansion"),
            &IoChain::new(),
        );
        with_abbrs_mut(|abbrset| {
            let mut described = Abbreviation::new(
                L!("aoshm5described").into(),
                L!("aoshm5described").into(),
                L!("expansion").into(),
                abbrs::Position::Command,
                false,
            );
            described.description = Some(L!("a description").into());
            abbrset.add(described);
        });
        let ctx = &mut foreground_here(parser);

        let completions = completions_of(ctx, "echo foo; ", TAB);
        let names = texts(&completions);
        assert!(names.contains(&"aoshm5emptyline".to_owned()), "{names:?}");
        // An abbreviation's description follows its expansion; one by a
        // regular expression has no name to complete.
        let described = completions
            .iter()
            .find(|c| c.completion == "aoshm5described")
            .expect("the abbreviation completes");
        assert_eq!(
            described.description.to_string(),
            "Abbreviation: expansion # a description"
        );
        assert!(!names.iter().any(|name| name.starts_with("aoshm5re")));
        // Nothing is suggested for an empty statement (fish-shell issue 1631).
        assert_eq!(texts_of(ctx, "echo foo; ", SUGGESTION), NONE);
        with_abbrs_mut(abbrs::AbbreviationSet::clear);
        ctx.parser()
            .eval(L!("functions -e aoshm5emptyline"), &IoChain::new());
    }

    /// Verifies: REQ-SHELL-52. Technique: partition. Oracle: specification.
    #[test]
    fn no_file_completes_after_a_command_of_no_word_or_for_an_empty_suggestion() {
        let _serial = serial();
        test_init();
        make_complete_test_tree();
        let TestParser {
            ref mut parser,
            ref mut pushed_dirs,
        } = TestParser::new();
        as_aosh_starts(parser);
        let ctx = &mut foreground_here(parser);

        // A command that expands to no word has no rules, and no files.
        assert_eq!(
            texts_of(ctx, "$aoshm5undefined test/complete_test/te", TAB),
            NONE
        );
        ctx.parser().pushd(pushed_dirs, "test/complete_test");
        // An empty argument is completed with files by Tab, never suggested.
        let files = texts_of(ctx, "aoshm5none ", TAB);
        assert!(files.contains(&"testfile".to_owned()), "{files:?}");
        assert_eq!(texts_of(ctx, "aoshm5none ", SUGGESTION), NONE);
        ctx.parser().popd(pushed_dirs);
    }

    /// Verifies: REQ-SHELL-53. Technique: partition. Oracle: specification.
    #[test]
    fn a_match_from_the_token_start_ranks_above_one_after_a_separator() {
        let _serial = serial();
        test_init();
        make_complete_test_tree();
        let vars = variables();
        let TestParser {
            ref mut parser,
            ref mut pushed_dirs,
        } = TestParser::new();
        parser.pushd(pushed_dirs, "test/complete_test/cwd-for-colon");
        let ctx = &mut OperationContext::test_only_foreground(parser, &vars, Box::new(no_cancel));

        for (cmdline, from_start, after_separator) in [
            (": ../colon:", "TTestWithColon", "test-file-in-cwd"),
            // Even when it has a case mismatch.
            (": ../colon:t", "../colon:TTestWithColon", "est-file-in-cwd"),
            // Even when it is not a prefix.
            (
                ": ../colon:Tes",
                "../colon:TTestWithColon",
                "../colon:test-file-in-cwd",
            ),
        ] {
            let completions = completions_of(ctx, cmdline, TAB);
            let found: Vec<_> = completions
                .iter()
                .map(|c| (c.completion.to_string(), c.r#match.from_separator))
                .collect();
            assert_eq!(
                found,
                [
                    (from_start.to_owned(), false),
                    (after_separator.to_owned(), true)
                ],
                "{cmdline}"
            );
            assert!(completions[0].r#match.rank() < completions[1].r#match.rank());
        }
        parser.popd(pushed_dirs);
    }

    /// Completes `cmdline` as an autosuggestion, holds that it has one
    /// completion, `completion`, and that the reader inserts it as `applied`.
    fn assert_applied(
        ctx: &mut OperationContext<'_>,
        cmdline: &str,
        completion: &str,
        applied: &str,
    ) {
        let cmdline = str2wcstring(cmdline);
        let completions = complete(&cmdline, SUGGESTION, ctx).0;
        assert_eq!(texts(&completions), [completion], "{cmdline}");
        let mut cursor = cmdline.len();
        let applied_line = completion_apply_to_command_line(
            ctx,
            &completions[0].completion,
            completions[0].flags,
            &cmdline,
            &mut cursor,
            /*append_only=*/ false,
            /*is_unique=*/ true,
        );
        assert_eq!(applied_line.to_string(), applied, "{cmdline}");
    }

    /// Verifies: REQ-SHELL-52, REQ-SHELL-231. Technique: partition. Oracle: specification.
    #[test]
    fn a_unique_completion_is_inserted_quoted_where_its_token_needs_quotes() {
        let _serial = serial();
        test_init();
        make_complete_test_tree();
        let vars = variables();
        let TestParser {
            ref mut parser,
            ref mut pushed_dirs,
        } = TestParser::new();
        let ctx = &mut OperationContext::test_only_foreground(parser, &vars, Box::new(no_cancel));

        // Inside an unclosed brace, no space follows.
        assert_applied(
            ctx,
            "touch test/complete_test/{testfi",
            "le",
            "touch test/complete_test/{testfile",
        );
        assert_applied(
            ctx,
            "touch test/complete_test/{something,testfi",
            "le",
            "touch test/complete_test/{something,testfile",
        );
        // A typed `[` makes the completion replace the token, quoted (fish-shell issue 5831).
        assert_applied(
            ctx,
            "touch test/complete_test/bracket[",
            "test/complete_test/bracket[abc]",
            "touch 'test/complete_test/bracket[abc]' ",
        );
        // A completion of another case replaces the token already.
        assert_eq!(
            ranked_texts_of(ctx, "touch test/complete_test/BRACKET[", TAB),
            ["test/complete_test/bracket[abc]"]
        );
        assert_applied(
            ctx,
            "echo (ls test/complete_test/bracket[",
            "test/complete_test/bracket[abc]",
            "echo (ls 'test/complete_test/bracket[abc]' ",
        );
        assert_applied(
            ctx,
            r"touch test/complete_test/gnarlybracket\\[",
            r"test/complete_test/gnarlybracket\[abc]",
            r"touch 'test/complete_test/gnarlybracket\\[abc]' ",
        );
        assert_applied(
            ctx,
            r"a=test/complete_test/bracket[",
            r"test/complete_test/bracket[abc]",
            r"a='test/complete_test/bracket[abc]' ",
        );
        // A variable naming a directory is followed by a slash.
        assert_applied(ctx, "echo $SOMEV", "AR", "echo $SOMEVAR ");
        assert_applied(ctx, "echo $SOMED", "IR", "echo $SOMEDIR/");
        assert_applied(ctx, r#"echo "$SOMED"#, "IR", r#"echo "$SOMEDIR/"#);

        ctx.parser()
            .pushd(pushed_dirs, "test/complete_test/cwd-for-colon");
        assert_applied(
            ctx,
            "touch ../colon",
            ":TTestWithColon",
            "touch ../colon:TTestWithColon ",
        );
        assert_applied(
            ctx,
            r#"touch "../colon:"#,
            "TTestWithColon",
            r#"touch "../colon:TTestWithColon" "#,
        );
        ctx.parser().popd(pushed_dirs);

        // A replacing completion keeps the rest of the line (fish-shell issue 8820).
        let mut cursor = 11;
        let applied_line = completion_apply_to_command_line(
            ctx,
            L!("Debug/"),
            CompleteFlags {
                replaces: Some(ReplacementScope::Token(WillReplaceToken::default())),
                ..CompleteFlags::NO_SPACE
            },
            L!("mv debug debug"),
            &mut cursor,
            true,
            /*is_unique=*/ false,
        );
        assert_eq!(applied_line, L!("mv debug Debug/"));
    }

    /// Verifies: REQ-SHELL-52. Technique: partition. Oracle: specification.
    #[test]
    fn function_names_complete_in_command_position_alone() {
        let _serial = serial();
        test_init();
        let vars = variables();
        let TestParser { ref mut parser, .. } = TestParser::new();
        as_aosh_starts(parser);
        parser.eval(L!("function scuttlebutt; end"), &IoChain::new());
        let ctx = &mut OperationContext::test_only_foreground(parser, &vars, Box::new(no_cancel));

        assert_eq!(texts_of(ctx, "echo (scuttlebut", TAB), ["t"]);
        // Not after `command` or `builtin`, whose rules are the data directory's
        // files (share/completions/command.fish, builtin.fish), which the crate's
        // tests do not load.
        assert_eq!(texts_of(ctx, "echo (command scuttlebut", TAB), NONE);
        assert_eq!(texts_of(ctx, "echo (builtin scuttlebut", TAB), NONE);
        // Not after a redirection.
        assert_eq!(texts_of(ctx, "echo hi > scuttlebut", TAB), NONE);
        // A builtin is described by its description.
        let builtins = completions_of(ctx, "functio", TAB);
        let function = builtins
            .iter()
            .find(|c| c.completion == "n")
            .expect("the builtin function completes");
        assert!(!function.description.is_empty());
        parser.eval(L!("functions -e scuttlebutt"), &IoChain::new());
    }

    /// Verifies: REQ-SHELL-228. Technique: partition. Oracle: specification.
    #[test]
    fn a_rule_s_arguments_complete_after_trailing_spaces() {
        let _serial = serial();
        test_init();
        let vars = variables();
        let TestParser { ref mut parser, .. } = TestParser::new();
        let ctx = &mut OperationContext::test_only_foreground(parser, &vars, Box::new(no_cancel));
        // Trailing spaces (fish-shell issue 1261).
        complete_add(
            L!("foobarbaz").into(),
            false,
            WString::new(),
            CompleteOptionType::ArgsOnly,
            ArgumentPolicy {
                files: FileCompletionPolicy::Skip,
                ..Default::default()
            },
            vec![],
            // An empty argument is offered never.
            L!("'' qux").into(),
            WString::new(),
            CompleteFlags {
                wants_suffix: WantsSuffix::Auto,
                ..Default::default()
            },
        );
        assert_eq!(texts_of(ctx, "foobarbaz ", TAB), ["qux"]);
        assert_eq!(texts_of(ctx, "foobarbaz   ", TAB), ["qux"]);
        complete_remove_all(WString::from("foobarbaz"), false, false);
    }

    /// Verifies: REQ-SHELL-52. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_already_on_the_line_is_marked_as_a_duplicate() {
        let _serial = serial();
        test_init();
        make_complete_test_tree();
        let vars = variables();
        let TestParser {
            ref mut parser,
            ref mut pushed_dirs,
        } = TestParser::new();
        parser.pushd(pushed_dirs, "test/complete_test");
        let ctx = &mut OperationContext::test_only_foreground(parser, &vars, Box::new(no_cancel));

        let completions = completions_of(ctx, "cat te", SUGGESTION);
        assert_eq!(texts(&completions), ["stfile"]);
        assert!(!completions[0].replaces_token());
        assert!(!completions[0].flags.duplicates_argument);
        let completions = completions_of(ctx, "cat testfile te", SUGGESTION);
        assert_eq!(texts(&completions), ["stfile"]);
        assert!(completions[0].flags.duplicates_argument);
        let completions = completions_of(ctx, "cat testfile TE", SUGGESTION);
        assert_eq!(texts(&completions), ["testfile"]);
        assert!(completions[0].replaces_token());
        assert!(completions[0].flags.duplicates_argument);
        ctx.parser().popd(pushed_dirs);
    }

    /// Verifies: REQ-SHELL-52. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_completes_after_an_equals_sign_or_a_colon() {
        let _serial = serial();
        test_init();
        make_complete_test_tree();
        let vars = variables();
        let TestParser {
            ref mut parser,
            ref mut pushed_dirs,
        } = TestParser::new();
        parser.pushd(pushed_dirs, "test/complete_test");
        let ctx = &mut OperationContext::test_only_foreground(parser, &vars, Box::new(no_cancel));

        for cmdline in [
            "something --abc=te",
            "something -abc=te",
            "something abc=te",
            "something abc:te",
        ] {
            assert_eq!(texts_of(ctx, cmdline, SUGGESTION), ["stfile"], "{cmdline}");
        }
        // The whole token is a file too: `equal=abc` from its start.
        assert_eq!(texts_of(ctx, "something equal=a", SUGGESTION), ["bc"]);
        assert_eq!(texts_of(ctx, "something abc=stfile", SUGGESTION), NONE);
        assert_eq!(texts_of(ctx, "something abc=stfile", TAB), ["abc=testfile"]);
        // A command substitution in the token is not run, so nothing completes.
        assert_eq!(texts_of(ctx, "something abc=(echo x)te", TAB), NONE);
        // An escaped separator is no separator.
        assert_eq!(texts_of(ctx, "something abc\\=te", SUGGESTION), NONE);
        // Zero escapes can cause problems. See fish-shell issue 1631.
        for cmdline in [
            "cat foo\\0",
            "cat foo\\0bar",
            "cat \\0",
            "cat te\\0",
            "cat abc=te\\0",
            "cat te[\\0",
            "cat te[\\x",
            "cat 'te\"",
        ] {
            assert_eq!(texts_of(ctx, cmdline, TAB), NONE, "{cmdline}");
        }
        ctx.parser().popd(pushed_dirs);
    }

    /// Verifies: REQ-SHELL-52, REQ-SHELL-231. Technique: partition. Oracle: specification.
    #[test]
    fn abbreviations_complete_in_command_position_without_a_space() {
        let _serial = serial();
        test_init();
        let vars = variables();
        let TestParser { ref mut parser, .. } = TestParser::new();
        parser.eval(
            L!("function testabbrsonetwothreefour; end"),
            &IoChain::new(),
        );
        with_abbrs_mut(|abbrset| {
            abbrset.add(Abbreviation::new(
                L!("somename").into(),
                L!("testabbrsonetwothreezero").into(),
                L!("expansion").into(),
                abbrs::Position::Command,
                false,
            ));
        });
        let ctx = &mut OperationContext::test_only_foreground(parser, &vars, Box::new(no_cancel));

        let completions = completions_of(ctx, "testabbrsonetwothree", TAB);
        assert_eq!(texts(&completions), ["zero", "four"]);
        // Abbreviations should not have a space after them.
        assert!(completions[0].flags.suffix_type().is_none());
        assert_eq!(
            completions[0].description.to_string(),
            "Abbreviation: expansion"
        );
        assert!(completions[1].flags.suffix_type().is_some());
        with_abbrs_mut(abbrs::AbbreviationSet::clear);
        parser.eval(L!("functions -e testabbrsonetwothreefour"), &IoChain::new());
    }

    /// Verifies: REQ-SHELL-229. Technique: partition. Oracle: specification.
    #[test]
    fn a_command_that_wraps_cd_through_another_completes_as_cd() {
        let _serial = serial();
        test_init();
        make_complete_test_tree();
        let vars = variables();
        let TestParser {
            ref mut parser,
            ref mut pushed_dirs,
        } = TestParser::new();
        parser.pushd(pushed_dirs, "test/complete_test");
        let ctx = &mut OperationContext::test_only_foreground(parser, &vars, Box::new(no_cancel));

        complete_add_wrapper(L!("cdwrap1").into(), L!("cd").into());
        complete_add_wrapper(L!("cdwrap2").into(), L!("cdwrap1").into());
        let cd = ranked_texts_of(ctx, "cd ", TAB);
        assert_ne!(cd, NONE);
        assert!(
            cd.iter().all(|directory| directory.ends_with('/')),
            "{cd:?}"
        );
        assert_eq!(ranked_texts_of(ctx, "cdwrap1 ", TAB), cd);
        assert_eq!(ranked_texts_of(ctx, "cdwrap2 ", TAB), cd);
        complete_remove_wrapper(L!("cdwrap1").into(), L!("cd"));
        complete_remove_wrapper(L!("cdwrap2").into(), L!("cdwrap1"));
        ctx.parser().popd(pushed_dirs);
    }

    /// The autosuggestion of `command` under `vars` is `expected`, or none
    /// where `expected` is `None`.
    fn assert_cd_suggestion(command: &str, expected: Option<&str>, vars: &PwdEnvironment) {
        let mut suggestions = complete(
            &str2wcstring(command),
            SUGGESTION,
            &mut OperationContext::background(vars, EXPANSION_LIMIT_BACKGROUND),
        )
        .0;
        sort_and_prioritise(&mut suggestions, TAB);
        assert_eq!(
            suggestions.first().map(|s| s.completion.to_string()),
            expected.map(str::to_owned),
            "{command}"
        );
    }

    /// The completion of `command` by a person's Tab is first `expected`.
    fn assert_cd_completion(parser: &mut Parser, command: &str, expected: &str) {
        let mut completions = complete(
            &str2wcstring(command),
            TAB,
            &mut OperationContext::foreground(parser, Box::new(no_cancel), EXPANSION_LIMIT_DEFAULT),
        )
        .0;
        sort_and_prioritise(&mut completions, TAB);
        assert_eq!(
            completions.first().map(|c| c.completion.to_string()),
            Some(expected.to_owned()),
            "{command}"
        );
    }

    /// The directories of the `cd` suggestion tests: names with spaces,
    /// backslashes and quotes, a unique chain, a hidden one and a loop.
    fn make_autosuggest_test_tree() {
        for directory in [
            "0foobar",
            "1foo bar",
            "2foo  bar",
            "3foo\\bar",
            "4foo'bar",
            "5foo\"bar",
            "start/unique2/unique3/multi4",
            "start/unique2/unique3/multi42",
            "start/unique2/.hiddenDir/moreStuff",
            "has_loop/loopy",
        ] {
            std::fs::create_dir_all(format!("test/autosuggest_test/{directory}")).unwrap();
        }
        // Ensure symlink don't cause us to chase endlessly.
        _ = std::fs::remove_file("test/autosuggest_test/has_loop/loopy/loop");
        std::os::unix::fs::symlink("../loopy", "test/autosuggest_test/has_loop/loopy/loop")
            .unwrap();
        std::fs::create_dir_all("test/test-home/test_autosuggest_suggest_special/").unwrap();
    }

    /// The directory names of the `cd` suggestion tests, by their digit.
    const SPECIAL_NAMES: [(&str, &str); 6] = [
        ("0", "foobar/"),
        ("1", "foo bar/"),
        ("2", "foo  bar/"),
        ("3", "foo\\bar/"),
        ("4", "foo'bar/"),
        ("5", "foo\"bar/"),
    ];

    /// Verifies: REQ-SHELL-52. Technique: partition. Oracle: specification.
    #[test]
    fn cd_suggestions_keep_spaces_backslashes_and_quotes_in_any_quoting() {
        let _serial = serial();
        test_init();
        make_autosuggest_test_tree();
        let TestParser {
            ref mut parser,
            ref mut pushed_dirs,
        } = TestParser::new();
        let vars = PwdEnvironment::default();
        for (digit, name) in SPECIAL_NAMES {
            for quote in ["", "\"", "'"] {
                let command = format!("cd {quote}test/autosuggest_test/{digit}");
                assert_cd_suggestion(&command, Some(name), &vars);
            }
        }
        parser.pushd(pushed_dirs, "test/autosuggest_test");
        for (digit, name) in SPECIAL_NAMES {
            for quote in ["", "\"", "'"] {
                assert_cd_suggestion(&format!("cd {quote}{digit}"), Some(name), &vars);
            }
        }
        parser.popd(pushed_dirs);
    }

    /// Verifies: REQ-SHELL-52, REQ-SHELL-51. Technique: partition. Oracle: specification.
    #[test]
    fn cd_suggestions_follow_variables_the_home_directory_unique_chains_and_loops() {
        let _serial = serial();
        test_init();
        make_autosuggest_test_tree();
        let TestParser {
            ref mut parser,
            ref mut pushed_dirs,
        } = TestParser::new();
        // Fake out the home directory
        parser.set_one(
            L!("HOME"),
            ParserEnvSetMode::new(EnvMode::LOCAL_EXPORTED),
            L!("test/test-home").to_owned(),
        );
        let mut vars = PwdEnvironment::default();
        vars.parent.vars.insert(
            L!("HOME").into(),
            parser.vars().get(L!("HOME")).unwrap().as_string(),
        );
        vars.parent.vars.insert(
            L!("AUTOSUGGEST_TEST_LOC").to_owned(),
            str2wcstring("test/autosuggest_test"),
        );
        assert_cd_suggestion("cd $AUTOSUGGEST_TEST_LOC/0", Some("foobar/"), &vars);
        assert_cd_suggestion("cd ~/test_autosuggest_suggest_specia", Some("l/"), &vars);
        // A single quote defeats the home directory's expansion.
        assert_cd_suggestion("cd '~/test_autosuggest_suggest_specia'", None, &vars);
        assert_cd_suggestion(
            "cd test/autosuggest_test/start/",
            Some("unique2/unique3/"),
            &vars,
        );
        assert_cd_suggestion(
            "cd test/autosuggest_test/has_loop/",
            Some("loopy/loop/"),
            &vars,
        );

        // Don't crash on ~ (fish-shell issue 2696). Note this is cwd dependent.
        parser.pushd(pushed_dirs, "test/autosuggest_test");
        std::fs::create_dir_all("~absolutelynosuchuser/path1/path2/").unwrap();
        assert_cd_suggestion("cd ~absolutelynosuchus", Some("er/path1/path2/"), &vars);
        assert_cd_suggestion("cd ~absolutelynosuchuser/", Some("path1/path2/"), &vars);
        assert_cd_completion(parser, "cd ~absolutelynosuchus", "er/");
        assert_cd_completion(parser, "cd ~absolutelynosuchuser/", "path1/");

        parser
            .vars()
            .remove(L!("HOME"), EnvSetMode::new(EnvMode::LOCAL_EXPORTED, false));
        parser.popd(pushed_dirs);
    }

    /// Verifies: REQ-SHELL-52. Technique: partition. Oracle: specification.
    #[test]
    fn nothing_is_suggested_after_a_statement_terminator_or_in_a_comment() {
        let _serial = serial();
        test_init();
        // Do not do file autosuggestions immediately after certain statement terminators - see
        // fish-shell issue 1631.
        for command in [
            "echo PIPE_TEST|",
            "echo PIPE_TEST&",
            "echo PIPE_TEST#comment",
            "echo PIPE_TEST;",
        ] {
            let suggestions = complete(
                &str2wcstring(command),
                SUGGESTION,
                &mut OperationContext::empty(),
            )
            .0;
            assert_eq!(texts(&suggestions), NONE, "{command}");
        }
        // Nor is anything completed in a comment, or a redirection in command position.
        let vars = variables();
        let TestParser { ref mut parser, .. } = TestParser::new();
        let ctx = &mut OperationContext::test_only_foreground(parser, &vars, Box::new(no_cancel));
        assert_eq!(texts_of(ctx, "echo foo # te", TAB), NONE);
        assert_eq!(texts_of(ctx, ">te", TAB), NONE);
    }

    /// The rules of the option tests, of the command `aoshm5options`: one
    /// for each style, with and without a required parameter.
    fn add_option_rules() {
        use CompleteOptionType::{ArgsOnly, DoubleLong, Short, SingleLong};
        use FileCompletionPolicy::{Force, Skip};
        let command = "aoshm5options";
        rule(command, "", ArgsOnly, Skip, false, &[], "positional", "");
        rule(command, "a", Short, Skip, false, &[], "", "");
        rule(command, "b", Short, Skip, true, &[], "bval1 bval2", "");
        rule(command, "c", Short, Skip, false, &[], "cval", "");
        rule(command, "old", SingleLong, Skip, true, &[], "oldval", "");
        rule(command, "long", DoubleLong, Skip, true, &[], "longval", "");
        rule(command, "opt", DoubleLong, Skip, false, &[], "optval", "");
        rule(
            command,
            "never",
            DoubleLong,
            Skip,
            false,
            &["false"],
            "",
            "",
        );
        rule(
            command,
            "always",
            DoubleLong,
            Skip,
            false,
            &["true", "", "true"],
            "",
            "",
        );
        rule(command, "file", DoubleLong, Force, true, &[], "", "");
    }

    /// The texts of the completions of `cmdline` of the best rank, sorted
    /// by their characters.
    fn sorted_texts_of(ctx: &mut OperationContext<'_>, cmdline: &str) -> Vec<String> {
        let mut found = ranked_texts_of(ctx, cmdline, TAB);
        found.sort();
        found
    }

    /// Verifies: REQ-SHELL-228. Technique: decision-table. Oracle: specification.
    #[test]
    fn short_options_group_and_take_their_argument_attached_or_after_them_if_required() {
        let _serial = serial();
        test_init();
        add_option_rules();
        let TestParser { ref mut parser, .. } = TestParser::new();
        let ctx = &mut foreground_here(parser);

        // After a lone dash, every option whose conditions hold.
        assert_eq!(
            sorted_texts_of(ctx, "aoshm5options -"),
            [
                "-always", "-file", "-long", "-opt", "-opt=", "a", "b", "c", "old"
            ]
        );
        // Grouped short options: those not yet in the group.
        assert_eq!(sorted_texts_of(ctx, "aoshm5options -a"), ["b", "c"]);
        // A required argument is attached or the next token, and nothing else is offered.
        assert_eq!(sorted_texts_of(ctx, "aoshm5options -b"), ["bval1", "bval2"]);
        assert_eq!(
            sorted_texts_of(ctx, "aoshm5options -ab"),
            ["bval1", "bval2"]
        );
        assert_eq!(
            sorted_texts_of(ctx, "aoshm5options -b "),
            ["bval1", "bval2"]
        );
        // An optional argument is attached alone; the next token is a positional one.
        assert_eq!(sorted_texts_of(ctx, "aoshm5options -c"), ["a", "b", "cval"]);
        assert_eq!(sorted_texts_of(ctx, "aoshm5options -c "), ["positional"]);
        // A short option that is no rule's ends the group.
        assert_eq!(sorted_texts_of(ctx, "aoshm5options -xa"), NONE);
        complete_remove_all(WString::from("aoshm5options"), false, false);
    }

    /// Verifies: REQ-SHELL-228. Technique: decision-table. Oracle: specification.
    #[test]
    fn long_and_old_style_options_take_their_argument_after_an_equals_sign_or_a_space() {
        let _serial = serial();
        test_init();
        make_complete_test_tree();
        add_option_rules();
        let TestParser { ref mut parser, .. } = TestParser::new();
        let ctx = &mut foreground_here(parser);

        assert_eq!(sorted_texts_of(ctx, "aoshm5options -old "), ["oldval"]);
        assert_eq!(sorted_texts_of(ctx, "aoshm5options --long "), ["longval"]);
        assert_eq!(sorted_texts_of(ctx, "aoshm5options --long="), ["longval"]);
        assert_eq!(sorted_texts_of(ctx, "aoshm5options --opt="), ["optval"]);
        assert_eq!(sorted_texts_of(ctx, "aoshm5options --opt "), ["positional"]);
        // An option with optional arguments is offered with its `=` too.
        assert_eq!(
            ranked_texts_of(ctx, "aoshm5options --o", TAB),
            ["pt", "pt="]
        );
        // A condition that fails hides its option; all conditions must hold.
        assert_eq!(ranked_texts_of(ctx, "aoshm5options --nev", TAB), NONE);
        assert_eq!(ranked_texts_of(ctx, "aoshm5options --alw", TAB), ["ays"]);
        // Where no parser runs them (a suggestion in the background), no
        // condition holds.
        let vars = PwdEnvironment::default();
        let background = &mut OperationContext::background(&vars, EXPANSION_LIMIT_BACKGROUND);
        assert_eq!(
            texts_of(background, "aoshm5options --alw", SUGGESTION),
            NONE
        );
        assert_eq!(
            texts_of(background, "aoshm5options --lon", SUGGESTION),
            ["g"]
        );
        // An option's name followed by more than `=` is no such option.
        let longer = texts_of(ctx, "aoshm5options --longer=", TAB);
        assert!(!longer.contains(&"longval".to_owned()), "{longer:?}");
        // `--force-files` beats `--no-files`.
        assert_eq!(
            ranked_texts_of(ctx, "aoshm5options --file test/complete_test/te", TAB),
            ["stfile"]
        );
        assert_eq!(
            texts_of(ctx, "aoshm5options test/complete_test/te", TAB),
            NONE
        );
        complete_remove_all(WString::from("aoshm5options"), false, false);
    }

    /// Verifies: REQ-SHELL-228. Technique: partition. Oracle: specification.
    #[test]
    fn no_option_is_offered_after_a_double_dash() {
        let _serial = serial();
        test_init();
        add_option_rules();
        let TestParser { ref mut parser, .. } = TestParser::new();
        let ctx = &mut foreground_here(parser);

        assert_eq!(sorted_texts_of(ctx, "aoshm5options -- -"), NONE);
        assert_eq!(sorted_texts_of(ctx, "aoshm5options -- "), ["positional"]);
        assert_eq!(sorted_texts_of(ctx, "aoshm5options -- po"), ["sitional"]);
        complete_remove_all(WString::from("aoshm5options"), false, false);
    }

    /// Verifies: REQ-SHELL-51, REQ-SHELL-52. Technique: partition. Oracle: observation.
    #[test]
    fn a_tilde_completes_the_names_of_the_system_s_accounts() {
        let _serial = serial();
        test_init();
        let TestParser { ref mut parser, .. } = TestParser::new();
        let ctx = &mut foreground_here(parser);

        // Every Linux system has the account root (passwd(5)).
        let completions = completions_of(ctx, "echo ~roo", TAB);
        let root = completions
            .iter()
            .find(|c| c.completion == "t")
            .expect("~roo completes to ~root");
        assert_eq!(root.description.to_string(), "Home for root");
        assert!(root.flags.suffix_type().is_none());
        // Another case replaces the token, unescaped.
        let completions = completions_of(ctx, "echo ~ROO", TAB);
        assert!(completions.iter().any(|c| c.completion == "~root"));
        assert_eq!(texts_of(ctx, "echo ~roo", SUGGESTION), ["t"]);
        // A slash ends the name, and a second tilde makes no name.
        assert!(!texts_of(ctx, "echo ~roo~", TAB).contains(&"t".to_owned()));
    }

    /// Verifies: REQ-SHELL-52. Technique: partition. Oracle: specification.
    #[test]
    fn variable_overrides_before_a_command_hold_for_its_rules_conditions() {
        let _serial = serial();
        test_init();
        make_complete_test_tree();
        rule(
            "aoshm5assigned",
            "",
            CompleteOptionType::ArgsOnly,
            FileCompletionPolicy::Skip,
            false,
            &["test \"$AOSHM5_ASSIGNED\" = yes"],
            "assigned",
            "",
        );
        complete_add_wrapper(
            WString::from("aoshm5wrapping"),
            WString::from("AOSHM5_ASSIGNED=yes aoshm5assigned"),
        );
        let TestParser { ref mut parser, .. } = TestParser::new();
        let ctx = &mut foreground_here(parser);

        assert_eq!(
            texts_of(ctx, "AOSHM5_ASSIGNED=yes aoshm5assigned ", TAB),
            ["assigned"]
        );
        // Without the override the condition fails: the rule, and its `--no-files`, do not hold.
        let unassigned = texts_of(ctx, "aoshm5assigned ", TAB);
        assert!(
            !unassigned.contains(&"assigned".to_owned()),
            "{unassigned:?}"
        );
        // A command substitution in an override is not run (it could launch missiles).
        let substituted = texts_of(ctx, "AOSHM5_ASSIGNED=(echo yes) aoshm5assigned ", TAB);
        assert!(
            !substituted.contains(&"assigned".to_owned()),
            "{substituted:?}"
        );
        // An override the Shell refuses (a read-only variable) takes the
        // overrides before it away too.
        let refused = texts_of(ctx, "AOSHM5_ASSIGNED=yes status=1 aoshm5assigned ", TAB);
        assert!(!refused.contains(&"assigned".to_owned()), "{refused:?}");
        // An override in a wrap target holds for the wrapped command.
        assert_eq!(texts_of(ctx, "aoshm5wrapping ", TAB), ["assigned"]);
        // In command position, an override's value completes as a file.
        let mut completions = completions_of(ctx, "AOSHM5=test/complete_test/te", TAB);
        sort_and_prioritise(&mut completions, TAB);
        assert_eq!(texts(&completions), ["stfile"]);
        assert!(completions[0].flags.keep_variable_override_prefix);
        complete_remove_all(WString::from("aoshm5assigned"), false, false);
        complete_remove_all(WString::from("aoshm5wrapping"), false, false);
    }

    /// Verifies: REQ-SHELL-52. Technique: partition. Oracle: specification.
    #[test]
    fn a_path_rule_completes_the_command_found_at_its_path() {
        let _serial = serial();
        test_init();
        make_complete_test_tree();
        // `complete -p` names the command's path as the Shell finds it, absolute.
        let path = std::fs::canonicalize("test/complete_test/testfile").unwrap();
        let path = str2wcstring(path.to_str().unwrap());
        complete_add(
            path.clone(),
            true,
            WString::new(),
            CompleteOptionType::ArgsOnly,
            ArgumentPolicy {
                files: FileCompletionPolicy::Skip,
                requires_param: false,
            },
            vec![],
            WString::from("pathval"),
            WString::new(),
            CompleteFlags::default(),
        );
        let TestParser { ref mut parser, .. } = TestParser::new();
        let ctx = &mut foreground_here(parser);

        assert_eq!(
            texts_of(ctx, "test/complete_test/testfile ", TAB),
            ["pathval"]
        );
        // The rule is the path's, not the name's.
        assert!(!texts_of(ctx, "testfile ", TAB).contains(&"pathval".to_owned()));
        complete_remove_all(path, true, false);
    }

    /// Verifies: REQ-SHELL-52. Technique: partition. Oracle: specification.
    #[test]
    fn a_command_is_described_by_the_describing_function() {
        let _serial = serial();
        test_init();
        make_complete_test_tree();
        let TestParser { ref mut parser, .. } = TestParser::new();
        parser.vars().set_pwd_from_getcwd();
        as_aosh_starts(parser);
        // Lines without a tab, with nothing after it, or naming a shorter
        // command describe nothing.
        parser.eval(
            L!("function __fish_describe_command
                    printf 'no tab here\\n'
                    printf 'te\\tshorter than the name typed\\n'
                    printf 'testfile\\t\\n'
                    printf 'testfile2\\t\u{df}harp\\n'
                    printf '%s\\t%s\\n' testfile 'a described command'
                end"),
            &IoChain::new(),
        );
        let ctx = &mut foreground_here(parser);

        // An executable found by its path is described by the function's line for its name.
        let completions = completions_of(ctx, "test/complete_test/testfil", TAB);
        let described = completions
            .iter()
            .find(|c| c.completion == "e")
            .expect("the executable completes");
        // The description's first letter is made upper case.
        assert_eq!(described.description.to_string(), "A described command");
        // A single letter, a wildcard, or directories alone are not described.
        let single = texts_of(ctx, "t", TAB);
        assert!(single.contains(&"rue".to_owned()), "{single:?}");
        let single = completions_of(ctx, "test/complete_test/t", TAB);
        let file = single
            .iter()
            .find(|c| c.completion == "estfile")
            .expect("the executable completes");
        // The file's own description, the describing function not asked.
        assert_eq!(file.description.to_string(), "command");
        // A wildcard completes no command (fish 4.10.0, observed).
        assert_eq!(texts_of(ctx, "test/complete_test/test*", TAB), NONE);
        assert_eq!(
            ranked_texts_of(ctx, "test/complete_test/fo", TAB),
            ["o1/", "o2/", "o3/"]
        );
        ctx.parser()
            .eval(L!("functions -e __fish_describe_command"), &IoChain::new());
        // Without a parser no command is described.
        let vars = PwdEnvironment::default();
        let background = &mut OperationContext::background(&vars, EXPANSION_LIMIT_BACKGROUND);
        let completions = completions_of(background, "test/complete_test/testfil", TAB);
        assert_eq!(texts(&completions), ["e"]);
        assert_eq!(completions[0].description.to_string(), "command");
    }

    /// Verifies: REQ-SHELL-52, REQ-SHELL-55. Technique: partition. Oracle: specification.
    #[test]
    fn a_suggestion_made_without_a_parser_names_the_rules_to_load() {
        let _serial = serial();
        test_init();
        let TestParser { ref mut parser, .. } = TestParser::new();
        parser.eval(L!("function aoshm5needsload; end"), &IoChain::new());
        let vars = PwdEnvironment::default();
        let (_, needs_load) = complete(
            L!("aoshm5needsload "),
            SUGGESTION,
            &mut OperationContext::background(&vars, EXPANSION_LIMIT_BACKGROUND),
        );
        assert_eq!(needs_load, [WString::from("aoshm5needsload")]);
        parser.eval(L!("functions -e aoshm5needsload"), &IoChain::new());
    }

    /// Verifies: REQ-SHELL-52. Technique: boundary. Oracle: specification.
    #[test]
    fn a_rule_that_completes_itself_ends_at_the_recursion_bound() {
        let _serial = serial();
        test_init();
        rule(
            "aoshm5recursive",
            "",
            CompleteOptionType::ArgsOnly,
            FileCompletionPolicy::Skip,
            false,
            &[],
            "(complete -C 'aoshm5recursive ')",
            "",
        );
        let TestParser { ref mut parser, .. } = TestParser::new();
        let ctx = &mut foreground_here(parser);

        assert_eq!(texts_of(ctx, "aoshm5recursive ", TAB), NONE);
        assert_eq!(ctx.parser().libdata().complete_recursion_level, 0);
        complete_remove_all(WString::from("aoshm5recursive"), false, false);
    }

    /// Verifies: REQ-SHELL-52. Technique: partition. Oracle: specification.
    #[test]
    fn the_history_variable_completes_with_its_newest_items_as_description() {
        let _serial = serial();
        test_init();
        let TestParser { ref mut parser, .. } = TestParser::new();
        // A private session (an empty `$fish_history`) keeps its history in memory.
        parser.set_one(
            L!("fish_history"),
            ParserEnvSetMode::new(EnvMode::LOCAL),
            WString::new(),
        );
        let history = History::new(history_id(parser.vars()));
        history.clear();
        for item in ["aoshm5one", "aoshm5two", "aoshm5three"] {
            history.add_commandline(WString::from(item));
        }
        let ctx = &mut foreground_here(parser);
        let completions = completions_of(ctx, "echo $histor", TAB);
        let variable = completions
            .iter()
            .find(|c| c.completion == "y")
            .expect("$history completes");
        // The newest first; as fish 4.10.0 does, the oldest item is left out.
        assert_eq!(variable.description.to_string(), "aoshm5three aoshm5two");
        history.clear();
    }

    /// Verifies: REQ-SHELL-229. Technique: scenario. Oracle: specification.
    #[test]
    fn a_wrap_chain_visits_each_command_once_and_its_first_file_policy_holds() {
        use CompleteOptionType::ArgsOnly;
        use FileCompletionPolicy::{Force, Skip};
        let _serial = serial();
        test_init();
        make_complete_test_tree();
        rule(
            "aoshm5outer",
            "",
            ArgsOnly,
            Skip,
            false,
            &[],
            "fromouter",
            "",
        );
        rule(
            "aoshm5inner",
            "",
            ArgsOnly,
            Force,
            false,
            &[],
            "frominner",
            "",
        );
        // A cycle, and a target of an override alone, which names no command.
        complete_add_wrapper(WString::from("aoshm5outer"), WString::from("aoshm5inner"));
        complete_add_wrapper(WString::from("aoshm5inner"), WString::from("aoshm5outer"));
        complete_add_wrapper(
            WString::from("aoshm5outer"),
            WString::from("AOSHM5_ONLY=assignment"),
        );
        let TestParser { ref mut parser, .. } = TestParser::new();
        let ctx = &mut foreground_here(parser);

        assert_eq!(
            ranked_texts_of(ctx, "aoshm5outer ", TAB),
            ["frominner", "fromouter"]
        );
        // The outer command's `--no-files` holds over the inner one's `--force-files`.
        assert_eq!(
            texts_of(ctx, "aoshm5outer test/complete_test/te", TAB),
            NONE
        );
        assert_eq!(
            ranked_texts_of(ctx, "aoshm5inner test/complete_test/te", TAB),
            ["stfile"]
        );
        complete_remove_all(WString::from("aoshm5outer"), false, false);
        complete_remove_all(WString::from("aoshm5inner"), false, false);
    }

    /// Verifies: REQ-SHELL-229. Technique: boundary. Oracle: invariant.
    #[test]
    fn a_wrap_chain_is_walked_to_its_depth_bound_and_no_further() {
        let _serial = serial();
        test_init();
        let link = |depth: usize| str2wcstring(format!("aoshm5chain{depth}"));
        for depth in 0..=MAXIMUM_WRAP_DEPTH {
            complete_add_wrapper(link(depth), link(depth + 1));
        }
        let last = format!("aoshm5chain{MAXIMUM_WRAP_DEPTH}");
        let beyond = format!("aoshm5chain{}", MAXIMUM_WRAP_DEPTH + 1);
        rule(
            &last,
            "",
            CompleteOptionType::ArgsOnly,
            FileCompletionPolicy::Skip,
            false,
            &[],
            "reached",
            "",
        );
        rule(
            &beyond,
            "",
            CompleteOptionType::ArgsOnly,
            FileCompletionPolicy::Skip,
            false,
            &[],
            "beyond",
            "",
        );
        let TestParser { ref mut parser, .. } = TestParser::new();
        let ctx = &mut foreground_here(parser);

        assert_eq!(ranked_texts_of(ctx, "aoshm5chain0 ", TAB), ["reached"]);
        for depth in 0..=MAXIMUM_WRAP_DEPTH + 1 {
            complete_remove_all(link(depth), false, false);
        }
    }

    /// Verifies: REQ-SHELL-52. Technique: fault-injection. Oracle: invariant.
    #[test]
    fn a_completion_cancelled_at_any_check_makes_a_part_and_leaves_no_override() {
        let _serial = serial();
        test_init();
        make_complete_test_tree();
        rule(
            "aoshm5cancel",
            "",
            CompleteOptionType::ArgsOnly,
            FileCompletionPolicy::Inherit,
            false,
            &["test \"$AOSHM5_CANCEL\" = yes"],
            "testcancel",
            "",
        );
        complete_add_wrapper(
            WString::from("aoshm5cancelwrap"),
            WString::from("AOSHM5_CANCEL=yes aoshm5cancel"),
        );
        let TestParser { ref mut parser, .. } = TestParser::new();
        as_aosh_starts(parser);
        parser.vars().set_pwd_from_getcwd();

        for cmdline in [
            "AOSHM5_CANCEL=yes aoshm5cancelwrap test/complete_test/te",
            "test/complete_test/testfil",
            "echo ~roo",
        ] {
            let whole = texts_of(&mut foreground_here(parser), cmdline, TAB);
            assert_ne!(whole, NONE, "{cmdline}");
            // Cancel at the first check, then at the second, and so on,
            // until a run ends before its cancelling check.
            for allowed in 0..128 {
                let checks = Rc::new(Cell::new(0_usize));
                let counted = Rc::clone(&checks);
                let cancel = Box::new(move || {
                    counted.set(counted.get() + 1);
                    counted.get() > allowed
                });
                let ctx =
                    &mut OperationContext::foreground(parser, cancel, EXPANSION_LIMIT_DEFAULT);
                let part = texts_of(ctx, cmdline, TAB);
                assert!(
                    part.iter().all(|text| whole.contains(text)),
                    "{cmdline} cancelled after {allowed} checks: {part:?} of {whole:?}"
                );
                assert_eq!(ctx.parser().libdata().complete_recursion_level, 0);
                assert!(ctx.parser().vars().get(L!("AOSHM5_CANCEL")).is_none());
                if checks.get() <= allowed {
                    break;
                }
            }
        }
        complete_remove_all(WString::from("aoshm5cancel"), false, false);
        complete_remove_all(WString::from("aoshm5cancelwrap"), false, false);
    }
}
