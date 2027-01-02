// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/complete.rs`; the completions of no command's
//! rules split from complete.rs; Cygwin's and Android's cases and the message
//! catalogue cut.
//!
//! The completions that come from no command's rules: commands (executables,
//! functions, builtins and directories) with their descriptions,
//! abbreviations, variable names after a `$` and account names after a `~`
//! (fish 4.10.0's `doc_src/interactive.rst`, "Tab Completion": "general
//! purpose completions, like for commands, variable names, usernames or
//! files"). A module of its own beside the completer, which asks it.

use std::collections::HashMap;
use std::ops::ControlFlow;
use std::os::unix::ffi::OsStrExt as _;
use std::time::{Duration, Instant};

use atomos_aosh_common::escape;
use atomos_aosh_wcstringutil::{StringFuzzyMatch, string_fuzzy_match_string};
use atomos_aosh_widestring::{WExt as _, bytes2wcstring};

use super::completer::Completer;
use super::{CompleteFlags, Completion, DescriptionFunc, SuffixType, WantsEscaping, WantsSuffix};
use crate::abbrs::with_abbrs;
use crate::builtins::{builtin_get_desc, builtin_get_names};
use crate::common::valid_var_name_char;
use crate::env::EnvMode;
use crate::exec::exec_subshell;
use crate::expand::{
    ExpandFlags, ExpandResultCode, PathFilter, expand_escape_string, expand_escape_variable,
    expand_to_receiver,
};
use crate::function;
use crate::history::{History, history_id};
use crate::prelude::*;
use crate::wildcard::wildcard_has;

/// Description for ~USER completion.
const COMPLETE_USER_DESC: &wstr = L!("Home for %s");

/// Description for short variables. The value is concatenated to this description.
const COMPLETE_VAR_DESC_VAL: &wstr = L!("Variable: %s");

/// Description for abbreviations.
const ABBR_DESC: &wstr = L!("Abbreviation: %s");

/// How long the accounts are walked for `~name` before the walk gives up.
const ACCOUNT_WALK_LIMIT: Duration = Duration::from_millis(200);

impl Completer<'_, '_> {
    /// If command to complete is short enough, substitute the description with the whatis information
    /// for the executable.
    fn complete_cmd_desc(&mut self, s: &wstr) {
        let Some(parser) = self.ctx.maybe_parser() else {
            return;
        };

        let cmd = s
            .chars()
            .rposition(|c| c == '/')
            .map_or(s, |pos| s.slice_from(pos + 1));

        // Using apropos with a single-character search term produces far too many results - require at
        // least two characters if we don't know the location of the whatis-database.
        if cmd.len() < 2 {
            return;
        }

        if wildcard_has(cmd) {
            return;
        }

        let keep_going =
            self.completions.as_list().iter().any(|c| {
                c.completion.is_empty() || c.completion.as_char_slice().last() != Some(&'/')
            });
        if !keep_going {
            return;
        }

        // First locate a list of possible descriptions using a single call to apropos or a direct
        // search if we know the location of the whatis database. This can take some time on slower
        // systems with a large set of manuals, but it should be ok since apropos is only called once.
        let lookup_cmd = sprintf!(
            "functions -q __fish_describe_command &&{ __fish_describe_command -- %s }",
            &escape(cmd)
        );

        let mut list = vec![];
        _ = exec_subshell(
            &lookup_cmd,
            parser,
            Some(&mut list),
            false, /* don't apply exit status */
        );

        // Then discard anything that is not a possible completion and put the result into a
        // hashtable with the completion as key and the description as value.
        let mut lookup = HashMap::with_capacity(list.len());
        // A typical entry is the command name, followed by a tab, followed by a description.
        for elstr in &mut list {
            // Skip cases without a tab, or without a description
            // Bizarre cases where the tab is part of the command will be filtered later.
            let Some(tab) = elstr.find_char('\t') else {
                continue;
            };

            // Make the set components. This is the stuff after the command.
            // For example:
            //  elstr = lsmod\ta description
            //  cmd = ls
            //  key = mod
            //  val = A description
            // Note an empty key is common and natural, if 'cmd' were already valid.
            let parts = elstr.as_mut_utfstr().split_at_mut(tab);
            let key = if parts.0.len() >= cmd.len() {
                &parts.0[cmd.len()..]
            } else {
                continue;
            };
            let val = &mut parts.1[1..];
            // An entry whose tab is its last character has no description.
            let Some(first) = val.as_char_slice_mut().first_mut() else {
                continue;
            };

            // And once again I make sure the first character is uppercased because I like it that
            // way, and I get to decide these things.
            let mut upper_chars = first.to_uppercase();
            if let (Some(c), None) = (upper_chars.next(), upper_chars.next()) {
                *first = c;
            }
            lookup.insert(key, &*val);
        }

        // Then do a lookup on every completion and if a match is found, change to the new
        // description.
        for completion in self.completions.as_list_mut() {
            let el = &completion.completion;
            if let Some(&desc) = lookup.get(el.as_utfstr()) {
                completion.description = desc.to_owned();
            }
        }
    }

    /// Complete the specified command name `str_cmd`. Search for executables in the path,
    /// executables defined using an absolute path, functions, builtins and directories for
    /// implicit cd commands.
    pub(super) fn complete_cmd(&mut self, str_cmd: &wstr) {
        // Append all possible executables
        let result = {
            let expand_flags = ExpandFlags {
                path_filter: Some(PathFilter::ExecutableFile),
                ..self.completion_expand_flags()
            };
            expand_to_receiver(
                str_cmd.to_owned(),
                &mut self.completions,
                expand_flags,
                self.ctx,
                None,
            )
            .result
        };
        if result == ExpandResultCode::Cancel {
            return;
        }
        if result == ExpandResultCode::Ok && self.flags.descriptions() {
            self.complete_cmd_desc(str_cmd);
        }

        // We don't really care if this succeeds or fails. If it succeeds this->completions will be
        // updated with choices for the user.
        _ = {
            // Append all matching directories
            let expand_flags = ExpandFlags {
                path_filter: Some(PathFilter::Directory {
                    for_cd_argument: None,
                }),
                ..self.completion_expand_flags()
            };
            expand_to_receiver(
                str_cmd.to_owned(),
                &mut self.completions,
                expand_flags,
                self.ctx,
                None,
            )
        };

        if str_cmd.is_empty() || (!str_cmd.contains('/') && str_cmd.as_char_slice()[0] != '~') {
            let include_hidden = str_cmd.as_char_slice().first() == Some(&'_');
            // Append all known matching functions
            let possible_comp: Vec<_> = function::get_names(include_hidden, self.ctx.vars())
                .into_iter()
                .map(Completion::from_completion)
                .collect();

            self.complete_strings(
                str_cmd,
                &{ Box::new(complete_function_desc) as DescriptionFunc },
                &possible_comp,
                CompleteFlags::default(),
                /* allow_nonliteral_leading_dot=*/ false,
            );

            // Append all matching builtins
            let possible_comp: Vec<_> = builtin_get_names()
                .map(wstr::to_owned)
                .map(Completion::from_completion)
                .collect();

            self.complete_strings(
                str_cmd,
                &{ Box::new(|name| builtin_get_desc(name).unwrap_or(L!("")).to_owned()) },
                &possible_comp,
                CompleteFlags::default(),
                /* allow_nonliteral_leading_dot=*/ false,
            );
        }
    }

    /// Attempt to complete an abbreviation for the given string.
    pub(super) fn complete_abbr(&mut self, cmd: &wstr) {
        // Copy the list of names and descriptions so as not to hold the lock across the call to
        // complete_strings.
        let mut possible_comp = Vec::new();
        let mut descs = HashMap::new();
        with_abbrs(|set| {
            for abbr in set.list() {
                if !abbr.is_regex() {
                    possible_comp.push(Completion::from_completion(abbr.key.clone()));
                    if let Some(description) = &abbr.description {
                        let desc = sprintf!("%s # %s", abbr.replacement, description);
                        descs.insert(abbr.key.clone(), desc);
                    } else {
                        descs.insert(abbr.key.clone(), abbr.replacement.clone());
                    }
                }
            }
        });

        // Every candidate is a key of `descs`, so each is described.
        let desc_func = move |key: &wstr| {
            descs
                .get(key)
                .map_or_else(WString::new, |replacement| sprintf!(ABBR_DESC, replacement))
        };
        self.complete_strings(
            cmd,
            &{ Box::new(desc_func) as _ },
            &possible_comp,
            CompleteFlags::NO_SPACE,
            /* allow_nonliteral_leading_dot=*/ false,
        );
    }

    /// Complete the specified string as an environment variable.
    /// Returns `true` if this was a variable, so we should stop completion.
    fn complete_variable(&mut self, s: &wstr, start_offset: usize) -> bool {
        let whole_var = s;
        let var = whole_var.slice_from(start_offset);
        let varlen = s.len() - start_offset;
        let mut res = false;

        for env_name in self.ctx.vars().get_names(EnvMode::default()) {
            let anchor_start = !self.flags.fuzzy_match();
            let Some(r#match) = string_fuzzy_match_string(var, &env_name, anchor_start) else {
                continue;
            };

            let mut flags = CompleteFlags {
                wants_suffix: WantsSuffix::Yes(SuffixType {
                    for_variable_name: true,
                }),
                ..Default::default()
            };
            let comp = if r#match.requires_full_replacement() {
                flags.wants_escaping = WantsEscaping::No;
                whole_var.slice_to(start_offset).to_owned() + env_name.as_utfstr()
            } else {
                // Take only the suffix.
                env_name.slice_from(varlen).to_owned()
            };

            let mut desc = WString::new();
            if self.flags.descriptions() {
                // $history can be huge, don't put all of it in the completion description; see
                // fish-shell issue 6288.
                if env_name == "history" {
                    let history = History::new(history_id(self.ctx.vars()));
                    let items = (1..history.size().min(64)).map_while(|i| history.item_at_index(i));
                    for (i, item) in items.enumerate() {
                        if i > 0 {
                            desc.push(' ');
                        }
                        desc.push_utfstr(&expand_escape_string(item.str()));
                    }
                } else {
                    // Can't use ctx.vars() here, it could be any variable.
                    let Some(var) = self.ctx.vars().get(&env_name) else {
                        continue;
                    };

                    let value = expand_escape_variable(&var);
                    desc = sprintf!(COMPLETE_VAR_DESC_VAL, value);
                }
            }

            // Append matching environment variables
            // TODO: need to propagate overflow here.
            _ = self
                .completions
                .add(Completion::new(comp, desc, r#match, flags));

            res = true;
        }

        res
    }

    /// Complete `s` as a variable's name where a `$` that expands (not
    /// escaped, not between single quotes) heads its last run of name
    /// characters. Returns `true` if this was a variable, so the completer
    /// completes nothing else.
    pub(super) fn try_complete_variable(&mut self, s: &wstr) -> bool {
        /// The quoting the scan stands in.
        #[derive(PartialEq)]
        enum Mode {
            /// Outside quotes.
            Unquoted,
            /// Between single quotes, where `$` is literal.
            SingleQuoted,
            /// Between double quotes, where `$` expands.
            DoubleQuoted,
        }
        use Mode::{DoubleQuoted, SingleQuoted, Unquoted};

        let mut mode = Unquoted;

        // Get the position of the dollar heading a (possibly empty) run of valid variable characters.
        let mut variable_start = None;

        let mut skip_next = false;
        for (in_pos, c) in s.chars().enumerate() {
            if skip_next {
                skip_next = false;
                continue;
            }

            if !valid_var_name_char(c) {
                // This character cannot be in a variable, reset the dollar.
                variable_start = None;
            }

            match c {
                '\\' => skip_next = true,
                '$' if (mode == Unquoted || mode == DoubleQuoted) => {
                    variable_start = Some(in_pos);
                }
                '\'' => {
                    if mode == SingleQuoted {
                        mode = Unquoted;
                    } else if mode == Unquoted {
                        mode = SingleQuoted;
                    }
                }
                '"' => {
                    if mode == DoubleQuoted {
                        mode = Unquoted;
                    } else if mode == Unquoted {
                        mode = DoubleQuoted;
                    }
                }
                _ => (),
            }
        }

        // Now complete if we have a variable start. Note the variable text may be empty; in that case
        // don't generate an autosuggestion, but do allow tab completion.
        let allow_empty = !self.flags.autosuggestion();
        let text_is_empty = variable_start == Some(s.len() - 1);
        match variable_start {
            Some(variable_start) if allow_empty || !text_is_empty => {
                self.complete_variable(s, variable_start + 1)
            }
            _ => false,
        }
    }

    /// Try to complete the specified string as a username. This is used by `~USER` type expansion.
    ///
    /// Returns `false` if unable to complete, `true` otherwise
    pub(super) fn try_complete_user(&mut self, s: &wstr) -> bool {
        if s.char_at(0) != '~' || s.contains('/') {
            return false;
        }

        let user_name = s.slice_from(1);
        if user_name.contains('~') {
            return false;
        }

        let start_time = Instant::now();
        let mut result = false;
        atomos_aosh_sys::accounts::for_each_name(|name| {
            if self.ctx.check_cancel() {
                return ControlFlow::Break(());
            }
            let pw_name = bytes2wcstring(name.as_bytes());
            if let Some(r#match) = StringFuzzyMatch::try_create(user_name, &pw_name, true) {
                self.add_user_completion(&pw_name, user_name.len(), r#match);
                result = true;
            }

            // If we've spent too much time (more than 200 ms) doing this give up.
            if start_time.elapsed() > ACCOUNT_WALK_LIMIT {
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        });
        result
    }

    /// Add the completion of the account `pw_name` that `match` matched with
    /// the `typed` characters after the `~`.
    fn add_user_completion(&mut self, pw_name: &wstr, typed: usize, r#match: StringFuzzyMatch) {
        let desc = sprintf!(COMPLETE_USER_DESC, pw_name);
        // Append a user name.
        // TODO: propagate overflow?
        let mut flags = CompleteFlags::NO_SPACE;
        let completion = if r#match.requires_full_replacement() {
            flags.wants_escaping = WantsEscaping::No;
            sprintf!("~%s", pw_name)
        } else {
            pw_name.slice_from(typed).to_owned()
        };
        _ = self
            .completions
            .add(Completion::new(completion, desc, r#match, flags));
    }
}

/// Returns a description for the specified function, or an empty string if none.
fn complete_function_desc(f: &wstr) -> WString {
    function::get_props(f).map_or_else(WString::new, |props| props.description.clone())
}
