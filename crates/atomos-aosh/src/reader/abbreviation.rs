// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/reader/reader.rs`; the abbreviation expansion
//! split from the reader, without `unwrap`, and tested.
//!
//! Expanding abbreviations (`abbr`) at the cursor.

use std::ops::Range;

use atomos_aosh_common::escape;
use atomos_aosh_wcstringutil::join_strings;

use super::{EditableLineTag, Reader};
use crate::{
    abbrs::{self, abbrs_match},
    ast::{self, Kind, is_same_node},
    editable_line::Edit,
    exec::exec_subshell,
    flog::flogf,
    parse_constants::{ParseTreeFlags, SourceRange},
    parse_util::locate_cmdsubst_range,
    parser::Parser,
    prelude::*,
};

/// Expands an abbreviation replacer, which may mean running its function.
/// Returns the replacement, or `None` to skip it. This may run fish script!
pub(super) fn expand_replacer(
    range: SourceRange,
    token: &wstr,
    repl: &abbrs::Replacer,
    parser: &mut Parser,
) -> Option<abbrs::Replacement> {
    if !repl.is_function {
        // Literal replacement cannot fail.
        flogf!(
            abbrs,
            "Expanded literal abbreviation <%s> -> <%s>",
            token,
            &repl.replacement
        );
        return Some(abbrs::Replacement::new(
            range,
            repl.replacement.clone(),
            repl.set_cursor_marker.clone(),
        ));
    }

    let mut cmd = escape(&repl.replacement);
    cmd.push(' ');
    cmd.push_utfstr(&escape(token));
    let _not_interactive = parser.push_scope(|s| {
        s.is_interactive = false;
        s.readonly_commandline = true;
    });

    let mut outputs = vec![];
    if exec_subshell(
        &cmd,
        parser,
        Some(&mut outputs),
        /*apply_exit_status=*/ false,
    )
    .is_err()
    {
        return None;
    }
    let result = join_strings(&outputs, '\n');
    flogf!(
        abbrs,
        "Expanded function abbreviation <%s> -> <%s>",
        token,
        result
    );

    Some(abbrs::Replacement::new(
        range,
        result,
        repl.set_cursor_marker.clone(),
    ))
}

/// A token of the command line where an abbreviation may stand: its place in the text and
/// whether it is a command.
pub(super) struct PositionedToken {
    /// The token's range in the text.
    range: SourceRange,
    /// Whether the token is the command of a statement.
    is_cmd: bool,
}

/// Extracts all the token ranges in `s`, along with whether they are a command.
/// Tokens containing command substitutions are skipped, and the tokens inside the substitutions
/// are taken instead; this ensures tokens are non-overlapping.
///
pub(super) fn extract_tokens(s: &wstr) -> Vec<PositionedToken> {
    let ast_flags = ParseTreeFlags {
        continue_after_error: true,
        accept_incomplete_tokens: true,
        leave_unterminated: true,
        ..ParseTreeFlags::default()
    };
    let ast = ast::parse(s, ast_flags, None);

    let mut result = vec![];
    let mut traversal = ast.walk();
    while let Some(node) = traversal.next() {
        // We are only interested in leaf nodes with source.
        if node.as_leaf().is_none() {
            continue;
        }
        let range = node.source_range();
        if range.length() == 0 {
            continue;
        }

        // If we have command subs, then we don't include this token; instead we recurse.
        let mut has_cmd_subs = false;
        let mut cmdsub_cursor = range.start();
        loop {
            match locate_cmdsubst_range(
                s,
                &mut cmdsub_cursor,
                /*accept_incomplete=*/ true,
                None,
                None,
            ) {
                Err(()) | Ok(None) => break,
                Ok(Some(cmdsub)) => {
                    if cmdsub.opening_paren_offset() >= range.end() {
                        break;
                    }
                    has_cmd_subs = true;
                    let Ok(command_start) = u32::try_from(cmdsub.command_range().start) else {
                        unreachable!(
                            "the command substitution opens before the token's end, so its \
                             command starts at most at that end, which a source range holds \
                             as a u32"
                        );
                    };
                    for mut t in extract_tokens(&s[cmdsub.command_range()]) {
                        t.range.start += command_start;
                        result.push(t);
                    }
                }
            }
        }

        if !has_cmd_subs {
            // Common case of no command substitutions in this leaf node.
            // Check if a node is the command portion of a decorated statement.
            let mut is_cmd = false;
            if let Kind::DecoratedStatement(stmt) = traversal.parent(node).kind() {
                is_cmd = is_same_node(node, &stmt.command);
            }
            result.push(PositionedToken { range, is_cmd });
        }
    }

    result
}

/// Expands at most one abbreviation at the given cursor position, updating the position if the
/// abbreviation wants to move the cursor. Uses the parser to run any abbreviations which want
/// function calls. Returns `None` if no abbreviations were expanded, otherwise the resulting
/// replacement.
pub fn reader_expand_abbreviation_at_cursor(
    cmdline: &wstr,
    cursor_pos: usize,
    parser: &mut Parser,
) -> Option<abbrs::Replacement> {
    // Find the token containing the cursor. Usually users edit from the end, so walk backwards.
    let tokens = extract_tokens(cmdline);
    let mut token: Option<_> = None;
    let mut cmdtok: Option<_> = None;

    for t in tokens.into_iter().rev() {
        let range = t.range;
        let is_cmd = t.is_cmd;
        if t.range.contains_inclusive(cursor_pos) {
            token = Some(t);
        }
        // The command is at or *before* the token the cursor is on,
        // and once we have a command we can stop.
        if token.is_some() && is_cmd {
            cmdtok = Some(range);
            break;
        }
    }
    let token = token?;
    let range = token.range;
    let position = if token.is_cmd {
        abbrs::Position::Command
    } else {
        abbrs::Position::Anywhere
    };
    // If the token itself is the command, we have no command to pass.
    let cmd = if token.is_cmd {
        None
    } else {
        cmdtok.map(|t| &cmdline[Range::<usize>::from(t)])
    };

    let token_str = &cmdline[Range::<usize>::from(range)];
    let replacers = abbrs_match(token_str, position, cmd.unwrap_or(L!("")));
    for replacer in replacers {
        if let Some(replacement) = expand_replacer(range, token_str, &replacer, parser) {
            return Some(replacement);
        }
    }
    None
}

impl Reader<'_> {
    /// Expands abbreviations at the current cursor position, minus the given cursor backtrack.
    /// This may change the command line but does NOT repaint it, to allow the caller to coalesce
    /// repaints. Returns true if an abbreviation was expanded.
    pub(super) fn expand_abbreviation_at_cursor(&mut self, cursor_backtrack: usize) -> bool {
        let (elt, el) = self.active_edit_line();
        if self.conf.expand_abbrev_ok && elt == EditableLineTag::Commandline {
            // Try expanding abbreviations.
            let cursor_pos = el.position().saturating_sub(cursor_backtrack);
            // An abbreviation's function runs fish script, which reaches the reader.
            let text = el.text().to_owned();
            if let Some(replacement) = self.with_parser(|parser| {
                reader_expand_abbreviation_at_cursor(&text, cursor_pos, parser)
            }) {
                self.push_edit(elt, Edit::new(replacement.range.into(), replacement.text));
                self.update_buff_pos(elt, replacement.cursor);
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::super::tests::{line_and_cursor, with_cursor_marked, with_reader};
    use super::{extract_tokens, reader_expand_abbreviation_at_cursor};
    use crate::abbrs::{Abbreviation, AbbreviationSet, Position, with_abbrs_mut};
    use crate::input::ReadlineCmd;
    use crate::io::IoChain;
    use crate::prelude::*;

    /// An abbreviation `name` that expands to `replacement` in `position`, after the commands
    /// `commands` (any when empty).
    fn abbreviation(
        name: &str,
        replacement: &str,
        position: Position,
        commands: &[&str],
    ) -> Abbreviation {
        let mut abbreviation = Abbreviation::new(
            WString::from_str(name),
            WString::from_str(name),
            WString::from_str(replacement),
            position,
            false,
        );
        abbreviation.commands = commands.iter().copied().map(WString::from_str).collect();
        abbreviation
    }

    /// The abbreviations the expansion tests share: `gco` in command position, `-C` anywhere,
    /// `co` after `git`, `solo` where there is no command, and `L` anywhere with a cursor
    /// marker.
    fn shared_abbreviations() -> Vec<Abbreviation> {
        let mut less = abbreviation("L", "% | less", Position::Anywhere, &[]);
        less.set_cursor_marker = Some(L!("%").to_owned());
        vec![
            abbreviation("gco", "git checkout", Position::Command, &[]),
            abbreviation("-C", "--color", Position::Anywhere, &[]),
            abbreviation("co", "checkout", Position::Anywhere, &["git"]),
            abbreviation("solo", "alone", Position::Anywhere, &[""]),
            less,
        ]
    }

    /// Run `expand-abbr` on a reader whose command line is `before` (the cursor at `^`), with
    /// `abbreviations` defined, the functions of `script` defined first, and abbreviation
    /// expansion allowed when `allowed`; give the line after it and the command's status.
    fn expand_abbr(
        before: &str,
        abbreviations: Vec<Abbreviation>,
        script: &str,
        allowed: bool,
    ) -> (String, bool) {
        with_reader(before, |reader| {
            if !script.is_empty() {
                reader
                    .with_parser(|parser| parser.eval(&WString::from_str(script), &IoChain::new()));
            }
            with_abbrs_mut(|set| {
                set.clear();
                for abbreviation in abbreviations {
                    set.add(abbreviation);
                }
            });
            reader.conf.expand_abbrev_ok = allowed;
            reader.handle_readline_command(ReadlineCmd::ExpandAbbr);
            let result = (
                with_cursor_marked(reader),
                reader.input_data.function_status,
            );
            with_abbrs_mut(AbbreviationSet::clear);
            result
        })
    }

    /// Verifies: REQ-SHELL-281. Technique: decision-table. Oracle: specification.
    ///
    /// `expand-abbr` after a space replaces the word before it by its expansion where the
    /// abbreviation's position and commands allow, places the cursor at the `--set-cursor`
    /// marker, and leaves every other line as it is, failing.
    #[test]
    fn expand_abbr_replaces_the_word_before_the_cursor_where_it_may_expand() {
        // (before, after, expanded)
        let cases = [
            ("gco ^", "git checkout ^", true),
            ("gco^", "git checkout^", true),
            ("echo hi; gco ^", "echo hi; git checkout ^", true),
            ("echo gco ^", "echo gco ^", false),
            ("ls -C ^", "ls --color ^", true),
            ("-C ^", "--color ^", true),
            ("git co ^", "git checkout ^", true),
            ("hg co ^", "hg co ^", false),
            ("solo ^", "alone ^", true),
            ("git solo ^", "git solo ^", false),
            ("ls L ^", "ls ^ | less ", true),
            ("nothing ^", "nothing ^", false),
            ("^", "^", false),
        ];
        for (before, after, expanded) in cases {
            assert_eq!(
                expand_abbr(before, shared_abbreviations(), "", true),
                (after.to_owned(), expanded),
                "before {before:?}"
            );
        }
    }

    /// Verifies: REQ-SHELL-281. Technique: partition. Oracle: specification.
    ///
    /// Only typed-in command lines expand abbreviations: a reader not configured to expand
    /// them (as `read` is) leaves the word as it is.
    #[test]
    fn a_reader_without_abbreviation_expansion_leaves_the_word() {
        assert_eq!(
            expand_abbr("gco ^", shared_abbreviations(), "", false),
            ("gco ^".to_owned(), false)
        );
    }

    /// Verifies: REQ-SHELL-281. Technique: decision-table. Oracle: specification.
    ///
    /// A `--function` abbreviation calls its function with the matched word and replaces the
    /// word by the function's output, its lines joined by newlines and its cursor marker
    /// erased; a function that fails leaves the word unchanged.
    #[test]
    fn a_function_abbreviation_replaces_the_word_by_the_function_output() {
        let script = "function abbreviation_test_vim; echo vim $argv; end
            function abbreviation_test_lines; printf '%s\\n' 'for x in *' '!' end; end
            function abbreviation_test_fails; echo ignored; return 1; end";
        let function = |name: &str, function: &str, marker: Option<&str>| {
            let mut defined = abbreviation(name, function, Position::Command, &[]);
            defined.replacement_is_function = true;
            defined.set_cursor_marker = marker.map(WString::from_str);
            defined
        };
        // (before, function, cursor marker, after, expanded)
        let cases = [
            (
                "notes.txt ^",
                "abbreviation_test_vim",
                None,
                "vim notes.txt ^",
                true,
            ),
            (
                "loop ^",
                "abbreviation_test_lines",
                Some("!"),
                "for x in *\n^\nend ",
                true,
            ),
            ("bad ^", "abbreviation_test_fails", None, "bad ^", false),
        ];
        for (before, name, marker, after, expanded) in cases {
            let (word, _) = line_and_cursor(before);
            let word = word.to_string();
            let word = word.trim_end();
            assert_eq!(
                expand_abbr(before, vec![function(word, name, marker)], script, true),
                (after.to_owned(), expanded),
                "before {before:?}"
            );
        }
        with_reader("^", |reader| {
            reader.with_parser(|parser| parser.eval(
                L!("functions -e abbreviation_test_vim abbreviation_test_lines abbreviation_test_fails"),
                &IoChain::new(),
            ));
        });
    }

    /// Verifies: REQ-SHELL-281. Technique: metamorphic. Oracle: relation.
    ///
    /// The `abbrs` debug category logs each expansion without changing it: with the category
    /// on, literal and function expansions give the same lines as with it off.
    #[test]
    fn logging_abbreviation_expansions_does_not_change_them() {
        let script = "function abbreviation_test_echo; echo expanded $argv; end";
        let cases = || {
            let mut function = abbreviation("fn", "abbreviation_test_echo", Position::Command, &[]);
            function.replacement_is_function = true;
            [("gco ^", shared_abbreviations()), ("fn ^", vec![function])]
        };
        let quiet: Vec<_> = cases()
            .into_iter()
            .map(|(before, abbreviations)| expand_abbr(before, abbreviations, script, true))
            .collect();
        let category = &crate::flog::categories::abbrs.enabled;
        let was_enabled = category.swap(true, Ordering::Relaxed);
        let logged: Vec<_> = cases()
            .into_iter()
            .map(|(before, abbreviations)| expand_abbr(before, abbreviations, script, true))
            .collect();
        category.store(was_enabled, Ordering::Relaxed);
        assert_eq!(logged, quiet);
        assert_eq!(quiet[1], ("expanded fn ^".to_owned(), true));
        with_reader("^", |reader| {
            reader.with_parser(|parser| {
                parser.eval(L!("functions -e abbreviation_test_echo"), &IoChain::new())
            });
        });
    }

    /// Verifies: REQ-SHELL-281. Technique: partition. Oracle: specification.
    ///
    /// The words of a command line are its tokens, a token holding a command substitution
    /// being replaced by the substitution's own words, and a word is a command where it
    /// starts a statement (also within a substitution).
    #[test]
    fn the_words_of_a_command_substitution_take_the_place_of_its_token() {
        let line = L!("echo (gco x)y (ls)");
        let words: Vec<(String, bool)> = extract_tokens(line)
            .into_iter()
            .map(|token| {
                (
                    line[std::ops::Range::<usize>::from(token.range)].to_string(),
                    token.is_cmd,
                )
            })
            .collect();
        assert_eq!(
            words,
            [
                ("echo".to_owned(), true),
                ("gco".to_owned(), true),
                ("x".to_owned(), false),
                ("ls".to_owned(), true),
            ]
        );
    }

    /// Verifies: REQ-SHELL-281. Technique: boundary. Oracle: specification.
    ///
    /// An abbreviation expands from anywhere in its word up to just after it, and an argument
    /// abbreviation is matched against the command of its own statement.
    #[test]
    fn expansion_finds_the_word_and_command_around_the_cursor() {
        let _serial = crate::tests::prelude::serial();
        crate::tests::prelude::test_init();
        let parser = &mut crate::tests::prelude::TestParser::new();
        with_abbrs_mut(|set| {
            set.clear();
            for abbreviation in shared_abbreviations() {
                set.add(abbreviation);
            }
        });
        let line = L!("git co; hg co");
        // (cursor, expanded text and its range start)
        let cases = [
            (4, Some(("checkout", 4))),
            (5, Some(("checkout", 4))),
            (6, Some(("checkout", 4))),
            (3, None),
            (13, None),
        ];
        for (cursor, expected) in cases {
            let replacement = reader_expand_abbreviation_at_cursor(line, cursor, parser);
            assert_eq!(
                replacement.map(|replacement| (
                    replacement.text.to_string(),
                    usize::try_from(replacement.range.start).unwrap()
                )),
                expected.map(|(text, start)| (text.to_owned(), start)),
                "cursor {cursor}"
            );
        }
        with_abbrs_mut(AbbreviationSet::clear);
    }
}
