// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/abbrs.rs`; a failing regex match logged instead
//! of a panic, its names by atomos's rules, its items documented and its tests
//! split by concern.
//!
//! Abbreviations: the shell's one set of abbreviations, which the `abbr` builtin defines, and the
//! matching of a token against them, which the reader's expansion, the highlighter and the
//! completions all ask.

use std::{
    collections::HashSet,
    sync::{LazyLock, Mutex, MutexGuard, PoisonError},
};

use atomos_aosh_pcre2::utf32::Regex;

use crate::flog::flog;
use crate::parse_constants::SourceRange;
use crate::prelude::*;

/// The shell's one set of abbreviations.
static ABBRS: LazyLock<Mutex<AbbreviationSet>> =
    LazyLock::new(|| Mutex::new(AbbreviationSet::default()));

/// Call `callback` with the shell's abbreviation set, held locked for the call, and return what
/// it returns; this is how a caller reads the abbreviations.
pub fn with_abbrs<R>(callback: impl FnOnce(&AbbreviationSet) -> R) -> R {
    let guard = ABBRS.lock().unwrap_or_else(PoisonError::into_inner);
    callback(&guard)
}

/// Call `callback` with the shell's abbreviation set, held locked for the call, and return what
/// it returns; this is how a caller changes the abbreviations.
pub fn with_abbrs_mut<R>(callback: impl FnOnce(&mut AbbreviationSet) -> R) -> R {
    let mut guard = ABBRS.lock().unwrap_or_else(PoisonError::into_inner);
    callback(&mut guard)
}

/// Return the shell's abbreviation set, locked until the guard is dropped, for a caller that
/// changes it over a longer stretch (the import of abbreviations from universal variables).
pub fn abbrs_get_set() -> MutexGuard<'static, AbbreviationSet> {
    ABBRS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Controls where in the command line abbreviations may expand.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Position {
    /// Expand in command position.
    Command,
    /// Expand in any token.
    Anywhere,
}

/// One abbreviation: the token it recognises, where, and what it expands to.
#[derive(Debug)]
pub struct Abbreviation {
    /// Abbreviation name. This is unique within the abbreviation set.
    /// This is used as the token to match unless we have a regex.
    pub name: WString,

    /// The key (recognised token) - either a literal or a regex pattern.
    pub key: WString,

    /// If set, use this regex to recognize tokens.
    /// If unset, the key is to be interpreted literally.
    /// Note that the fish interface enforces that regexes match the entire token;
    /// we accomplish this by surrounding the regex in ^ and $.
    pub regex: Option<Box<Regex>>,

    /// The commands this abbr is valid for (or empty if any)
    pub commands: Vec<WString>,

    /// Replacement string.
    pub replacement: WString,

    /// If set, the replacement is a function name.
    pub replacement_is_function: bool,

    /// Expansion position.
    pub position: Position,

    /// If set, then move the cursor to the first instance of this string in the expansion.
    pub set_cursor_marker: Option<WString>,

    /// Mark if we came from a universal variable.
    pub from_universal: bool,

    /// Extra description, shown in the completion pager.
    pub description: Option<WString>,
}

impl Abbreviation {
    /// Construct from a name, a key which matches a token, a replacement token, a position, and
    /// whether we are derived from a universal variable.
    #[must_use]
    pub fn new(
        name: WString,
        key: WString,
        replacement: WString,
        position: Position,
        from_universal: bool,
    ) -> Self {
        Self {
            name,
            key,
            regex: None,
            commands: vec![],
            replacement,
            replacement_is_function: false,
            position,
            set_cursor_marker: None,
            from_universal,
            description: None,
        }
    }

    /// Return true if this is a regex abbreviation.
    #[must_use]
    pub fn is_regex(&self) -> bool {
        self.regex.is_some()
    }

    /// Return true if we match a token at a given position, in the arguments of `command`.
    ///
    /// A `--regex` abbreviation whose match fails with an error (PCRE2's match limit, reached
    /// by a pattern that backtracks without end) does not match, and the error is logged as a
    /// warning: the shell goes on with the token as it was typed.
    pub fn matches(&self, token: &wstr, position: Position, command: &wstr) -> bool {
        if !self.matches_position(position) {
            return false;
        }

        if !self.commands.is_empty() && !self.commands.contains(&command.to_owned()) {
            return false;
        }

        match &self.regex {
            Some(regex) => match regex.is_match(token.as_char_slice()) {
                Ok(matched) => matched,
                Err(error) => {
                    flog!(
                        warning,
                        "Abbreviation",
                        self.name,
                        "could not be matched:",
                        error.to_string()
                    );
                    false
                }
            },
            None => self.key == token,
        }
    }

    /// Return if we expand in a given position.
    fn matches_position(&self, position: Position) -> bool {
        self.position == Position::Anywhere || self.position == position
    }
}

/// The result of an abbreviation expansion.
#[derive(Debug, PartialEq)]
pub struct Replacer {
    /// The string to use to replace the incoming token, either literal or as a function name.
    pub replacement: WString,

    /// If true, treat 'replacement' as the name of a function.
    pub is_function: bool,

    /// If set, the cursor should be moved to the first instance of this string in the expansion.
    pub set_cursor_marker: Option<WString>,
}

/// The expansion of an abbreviation in the command line: the range it replaces, the text it
/// puts there, and where the cursor goes, which the reader applies as one edit.
#[derive(Debug)]
pub struct Replacement {
    /// The original range of the token in the command line.
    pub range: SourceRange,

    /// The string to replace with.
    pub text: WString,

    /// The new cursor location, or none to use the default.
    /// This is relative to the original range.
    pub cursor: Option<usize>,
}

impl Replacement {
    /// Construct a replacement from a replacer.
    /// The `range` is the range of the text matched by the replacer in the command line.
    /// The text is passed in separately as it may be the output of the replacer's function.
    #[must_use]
    pub fn new(range: SourceRange, mut text: WString, set_cursor_marker: Option<WString>) -> Self {
        let mut cursor = None;
        if let Some(set_cursor_marker) = set_cursor_marker {
            let matched = text
                .as_char_slice()
                .windows(set_cursor_marker.len())
                .position(|window| window == set_cursor_marker.as_char_slice());

            if let Some(start) = matched {
                text.replace_range(start..(start + set_cursor_marker.len()), L!(""));
                cursor = Some(start + range.start as usize);
            }
        }
        Self {
            range,
            text,
            cursor,
        }
    }
}

/// A set of abbreviations, in definition order, which a caller reads and changes through
/// [`with_abbrs`] and [`with_abbrs_mut`].
#[derive(Debug, Default)]
pub struct AbbreviationSet {
    /// List of abbreviations, in definition order.
    abbrs: Vec<Abbreviation>,

    /// Set of used abbreviation names.
    /// This is to avoid a linear scan when adding new abbreviations.
    used_names: HashSet<WString>,
}

impl AbbreviationSet {
    /// Return the list of replacers for an input token, in priority order.
    /// The `position` is given to describe where the token was found.
    #[must_use]
    pub fn r#match(&self, token: &wstr, position: Position, command: &wstr) -> Vec<Replacer> {
        let mut result = vec![];

        // Later abbreviations take precedence so walk backwards.
        for abbr in self.abbrs.iter().rev() {
            if abbr.matches(token, position, command) {
                result.push(Replacer {
                    replacement: abbr.replacement.clone(),
                    is_function: abbr.replacement_is_function,
                    set_cursor_marker: abbr.set_cursor_marker.clone(),
                });
            }
        }
        result
    }

    /// Return whether we would have at least one replacer for a given token.
    #[must_use]
    pub fn has_match(&self, token: &wstr, position: Position, command: &wstr) -> bool {
        self.abbrs
            .iter()
            .any(|abbr| abbr.matches(token, position, command))
    }

    /// Add an abbreviation. Any abbreviation with the same name is replaced.
    ///
    /// # Panics
    ///
    /// Panics when the abbreviation's name is empty.
    pub fn add(&mut self, abbr: Abbreviation) {
        assert!(!abbr.name.is_empty(), "Invalid name");
        let inserted = self.used_names.insert(abbr.name.clone());
        if !inserted {
            // Name was already used, do a linear scan to find it.
            let existing = self
                .abbrs
                .iter()
                .position(|a| a.name == abbr.name && a.commands == abbr.commands);

            if let Some(index) = existing {
                // Exact match found (name + commands), delete old abbr.
                self.abbrs.remove(index);
            }
        }
        self.abbrs.push(abbr);
    }

    /// Rename an abbreviation. This asserts that the old name is used, and the new name is not; the
    /// caller should check these beforehand with `has_name()`.
    ///
    /// # Panics
    ///
    /// Panics when no abbreviation has `old_name` with exactly these `commands`.
    pub fn rename(&mut self, old_name: &wstr, new_name: &wstr, commands: &[WString]) {
        let Some(abbreviation) = self
            .abbrs
            .iter_mut()
            .find(|a| a.name == old_name && a.commands == commands)
        else {
            unreachable!(
                "Abbreviation to rename was not found: the caller checks that it exists, under \
                 the same lock, before it renames"
            );
        };
        abbreviation.name = new_name.to_owned();

        self.used_names.insert(new_name.to_owned());
        self.on_remove(old_name);
    }

    /// Erase an abbreviation by name and command restrictions.
    /// Return true if erased, false if not found.
    pub fn erase(&mut self, name: &wstr, commands: &[WString]) -> bool {
        let Some(index) = self
            .abbrs
            .iter()
            .position(|a| a.name == name && a.commands == commands)
        else {
            return false;
        };

        self.abbrs.remove(index);
        self.on_remove(name);

        true
    }

    /// Remove every abbreviation, so that a test leaves the shell's set empty for the next one.
    #[cfg(test)]
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    /// Return true if we have an abbreviation with the given name.
    #[must_use]
    pub fn has_name(&self, name: &wstr) -> bool {
        self.used_names.contains(name)
    }

    /// Return a reference to the abbreviation list.
    #[must_use]
    pub fn list(&self) -> &[Abbreviation] {
        &self.abbrs
    }

    /// Checks if any other abbreviation still uses `name`, removing it from `used_names` if not.
    fn on_remove(&mut self, name: &wstr) {
        if self.abbrs.iter().any(|a| a.name == name) {
            return;
        }

        let removed = self.used_names.remove(name);
        assert!(removed, "Name was not in used_names but should have been");
    }
}

/// Return the list of replacers for an input token, in priority order, using the global set.
/// The `position` is given to describe where the token was found.
#[must_use]
pub fn abbrs_match(token: &wstr, position: Position, command: &wstr) -> Vec<Replacer> {
    with_abbrs(|set| set.r#match(token, position, command))
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Abbreviation, AbbreviationSet, Position, abbrs_match, with_abbrs_mut};
    use crate::editable_line::{Edit, apply_edit};
    use crate::highlight::HighlightSpec;
    use crate::prelude::*;
    use crate::reader::reader_expand_abbreviation_at_cursor;
    use crate::tests::prelude::*;

    /// Add the abbreviations the matching and expansion tests use to the shell's set.
    fn add_test_abbreviations() {
        with_abbrs_mut(|abbrs| {
            abbrs.add(Abbreviation::new(
                L!("gc").to_owned(),
                L!("gc").to_owned(),
                L!("git checkout").to_owned(),
                Position::Command,
                false,
            ));
            abbrs.add(Abbreviation::new(
                L!("foo").to_owned(),
                L!("foo").to_owned(),
                L!("bar").to_owned(),
                Position::Command,
                false,
            ));
            abbrs.add(Abbreviation::new(
                L!("gx").to_owned(),
                L!("gx").to_owned(),
                L!("git checkout").to_owned(),
                Position::Command,
                false,
            ));
            abbrs.add(Abbreviation::new(
                L!("yin").to_owned(),
                L!("yin").to_owned(),
                L!("yang").to_owned(),
                Position::Anywhere,
                false,
            ));
        });
    }

    /// Match `token` in `position` against the shell's set, and assert that it yields no
    /// replacement when `expected` is `None`, and else exactly the one replacement `expected`.
    fn assert_matches(token: &wstr, position: Position, expected: Option<&wstr>) {
        let result = abbrs_match(token, position, L!(""));
        match expected {
            None => assert_eq!(result, vec![]),
            Some(expected) => assert_eq!(
                result
                    .into_iter()
                    .map(|a| a.replacement)
                    .collect::<Vec<_>>(),
                vec![expected.to_owned()]
            ),
        }
    }

    /// Expand the abbreviation at `cursor` (the end when `None`) of `command_line`, and return
    /// the expanded command line, or `None` when nothing expands there.
    fn expand_abbreviation_in_command(
        parser: &mut TestParser,
        command_line: &wstr,
        cursor: Option<usize>,
    ) -> Option<WString> {
        let replacement = reader_expand_abbreviation_at_cursor(
            command_line,
            cursor.unwrap_or(command_line.len()),
            parser,
        )?;
        let mut command_line_expanded = command_line.to_owned();
        let mut colours = vec![HighlightSpec::new(); command_line.len()];
        apply_edit(
            &mut command_line_expanded,
            &mut colours,
            &Edit::new(replacement.range.into(), replacement.text),
        );
        Some(command_line_expanded)
    }

    /// Assert that expanding the abbreviation at `cursor` of `command_line` gives `expected`.
    fn assert_expands(
        parser: &mut TestParser,
        command_line: &wstr,
        cursor: Option<usize>,
        expected: Option<&wstr>,
    ) {
        let actual = expand_abbreviation_in_command(parser, command_line, cursor);
        assert_eq!(actual, expected.map(ToOwned::to_owned));
    }

    /// Verifies: REQ-SHELL-282. Technique: partition. Oracle: specification.
    ///
    /// A literal abbreviation matches only the word that is its name, and nothing matches an
    /// empty or unknown word.
    #[test]
    fn abbreviations_match_only_their_own_token() {
        let _serial = serial();
        test_init();
        add_test_abbreviations();

        let command_position = Position::Command;
        assert_matches(L!(""), command_position, None);
        assert_matches(L!("nothing"), command_position, None);

        assert_matches(L!("gc"), command_position, Some(L!("git checkout")));
        assert_matches(L!("foo"), command_position, Some(L!("bar")));

        with_abbrs_mut(AbbreviationSet::clear);
    }

    /// Verifies: REQ-SHELL-281. Technique: decision-table. Oracle: specification.
    ///
    /// An abbreviation expands at the cursor in command position (after `;`, in a command
    /// substitution, after `if` or a decoration), not as an argument, and an `anywhere`
    /// abbreviation expands as an argument too.
    #[test]
    fn abbreviations_expand_at_the_cursor_where_their_position_allows() {
        let _serial = serial();
        test_init();
        let parser = &mut TestParser::new();
        add_test_abbreviations();

        assert_expands(parser, L!("just a command"), Some(3), None);
        assert_expands(
            parser,
            L!("gc somebranch"),
            Some(0),
            Some(L!("git checkout somebranch")),
        );

        assert_expands(
            parser,
            L!("gc somebranch"),
            Some("gc".chars().count()),
            Some(L!("git checkout somebranch")),
        );

        // Space separation.
        assert_expands(
            parser,
            L!("gx somebranch"),
            Some("gc".chars().count()),
            Some(L!("git checkout somebranch")),
        );

        assert_expands(
            parser,
            L!("echo hi ; gc somebranch"),
            Some("echo hi ; g".chars().count()),
            Some(L!("echo hi ; git checkout somebranch")),
        );

        assert_expands(
            parser,
            L!("echo (echo (echo (echo (gc "),
            Some("echo (echo (echo (echo (gc".chars().count()),
            Some(L!("echo (echo (echo (echo (git checkout ")),
        );

        // If commands should be expanded.
        assert_expands(parser, L!("if gc"), None, Some(L!("if git checkout")));

        // Others should not be.
        assert_expands(parser, L!("of gc"), None, None);

        // Other decorations generally should be.
        assert_expands(
            parser,
            L!("command gc"),
            None,
            Some(L!("command git checkout")),
        );

        // yin/yang expands everywhere.
        assert_expands(parser, L!("command yin"), None, Some(L!("command yang")));

        with_abbrs_mut(AbbreviationSet::clear);
    }

    /// Verifies: REQ-SHELL-282. Technique: state-transition. Oracle: specification.
    ///
    /// `abbr --rename` moves an abbreviation to its new name, the old one no longer known, and
    /// `--erase` removes it by name once.
    #[test]
    fn a_renamed_abbreviation_answers_to_its_new_name_only() {
        let _serial = serial();
        test_init();

        with_abbrs_mut(|abbreviations| {
            let mut add = |name: &wstr, replacement: &wstr, position: Position| {
                abbreviations.add(Abbreviation {
                    name: name.into(),
                    key: name.into(),
                    regex: None,
                    commands: vec![],
                    replacement: replacement.into(),
                    replacement_is_function: false,
                    position,
                    set_cursor_marker: None,
                    from_universal: false,
                    description: None,
                });
            };
            add(L!("gc"), L!("git checkout"), Position::Command);
            add(L!("foo"), L!("bar"), Position::Command);
            add(L!("gx"), L!("git checkout"), Position::Command);
            add(L!("yin"), L!("yang"), Position::Anywhere);

            assert!(!abbreviations.has_name(L!("gcc")));
            assert!(abbreviations.has_name(L!("gc")));

            abbreviations.rename(L!("gc"), L!("gcc"), &[]);
            assert!(abbreviations.has_name(L!("gcc")));
            assert!(!abbreviations.has_name(L!("gc")));

            assert!(!abbreviations.erase(L!("gc"), &[]));
            assert!(abbreviations.erase(L!("gcc"), &[]));
            assert!(!abbreviations.erase(L!("gcc"), &[]));
            abbreviations.clear();
        });
    }

    mod set {
        use atomos_aosh_pcre2::utf32::RegexBuilder;

        use super::super::{
            Abbreviation, AbbreviationSet, Position, Replacement, abbrs_get_set, with_abbrs,
            with_abbrs_mut,
        };
        use crate::parse_constants::SourceRange;
        use crate::prelude::*;
        use crate::re::{regex_make_anchored, to_boxed_chars};
        use crate::tests::prelude::serial;

        /// A literal abbreviation `name` that expands to `replacement` in `position`, for the
        /// commands `commands` (any when empty).
        fn literal(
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

        /// An abbreviation `name` matching the words `pattern` matches whole, as `abbr --add
        /// --regex` builds it.
        fn regex(name: &str, pattern: &str, replacement: &str) -> Abbreviation {
            let pattern = WString::from_str(pattern);
            let mut builder = RegexBuilder::new();
            builder.caseless(false).block_utf_pattern_directive(true);
            let compiled = builder
                .build(to_boxed_chars(&regex_make_anchored(&pattern)))
                .unwrap();
            let mut abbreviation = literal(name, replacement, Position::Command, &[]);
            abbreviation.key = pattern;
            abbreviation.regex = Some(Box::new(compiled));
            abbreviation
        }

        /// The replacements `set` gives for `token` in `position` after `command`, in priority
        /// order.
        fn replacements(
            set: &AbbreviationSet,
            token: &str,
            position: Position,
            command: &str,
        ) -> Vec<String> {
            set.r#match(
                &WString::from_str(token),
                position,
                &WString::from_str(command),
            )
            .into_iter()
            .map(|replacer| replacer.replacement.to_string())
            .collect()
        }

        /// The names of the abbreviations of `set`, in definition order.
        fn names(set: &AbbreviationSet) -> Vec<String> {
            set.list()
                .iter()
                .map(|abbreviation| abbreviation.name.to_string())
                .collect()
        }

        /// Verifies: REQ-SHELL-282. Technique: state-transition. Oracle: specification.
        ///
        /// A newer definition of a name replaces the older one, which no longer matches, and
        /// the redefined abbreviation counts as the newest.
        #[test]
        fn a_newer_definition_of_a_name_replaces_the_older() {
            let mut set = AbbreviationSet::default();
            set.add(literal("gco", "git checkout", Position::Command, &[]));
            set.add(literal("gp", "git push", Position::Command, &[]));
            set.add(literal("gco", "git commit", Position::Command, &[]));
            assert_eq!(names(&set), ["gp", "gco"]);
            assert_eq!(
                replacements(&set, "gco", Position::Command, ""),
                ["git commit"]
            );
            assert!(set.has_name(L!("gco")));
            assert!(!set.has_name(L!("git")));
        }

        /// Verifies: REQ-SHELL-282. Technique: partition, boundary. Oracle: specification.
        ///
        /// A `--regex` abbreviation matches the words its pattern matches whole, not by its
        /// name, and several matching abbreviations come newest first.
        #[test]
        fn a_regex_abbreviation_matches_whole_words_and_the_newest_comes_first() {
            let mut set = AbbreviationSet::default();
            set.add(regex("vim_edit_texts", r".+\.txt", "vim"));
            set.add(literal(
                "notes.txt",
                "less notes.txt",
                Position::Command,
                &[],
            ));
            assert!(set.list()[0].is_regex());
            assert!(!set.list()[1].is_regex());
            assert_eq!(set.list()[0].key, L!(r".+\.txt"));

            // (token, replacements in priority order)
            let cases: &[(&str, &[&str])] = &[
                ("a.txt", &["vim"]),
                ("notes.txt", &["less notes.txt", "vim"]),
                (".txt", &[]),
                ("a.txt.bak", &[]),
                ("vim_edit_texts", &[]),
            ];
            for &(token, expected) in cases {
                assert_eq!(
                    replacements(&set, token, Position::Command, ""),
                    expected,
                    "token {token:?}"
                );
                assert_eq!(
                    set.has_match(&WString::from_str(token), Position::Command, L!("")),
                    !expected.is_empty(),
                    "token {token:?}"
                );
            }
        }

        /// Verifies: REQ-SHELL-281. Technique: boundary. Oracle: specification.
        ///
        /// A `--regex` abbreviation whose pattern backtracks past PCRE2's match limit on a
        /// token does not match it, and the shell goes on: no expansion, no abort.
        #[test]
        fn a_regex_abbreviation_whose_match_fails_matches_nothing() {
            let mut set = AbbreviationSet::default();
            set.add(regex("runaway", "(a+)+$", "never"));
            let token = format!("{}b", "a".repeat(64));
            assert_eq!(
                replacements(&set, &token, Position::Command, ""),
                Vec::<String>::new()
            );
            assert!(!set.has_match(&WString::from_str(&token), Position::Command, L!("")));
            assert_eq!(replacements(&set, "aaa", Position::Command, ""), ["never"]);
        }

        /// Verifies: REQ-SHELL-282. Technique: decision-table. Oracle: specification.
        ///
        /// A `command` abbreviation matches only as a command, an `anywhere` one in any
        /// position, and a `--command` one only after one of its commands (the empty command
        /// meaning none).
        #[test]
        fn an_abbreviation_matches_only_in_its_position_and_after_its_commands() {
            let mut set = AbbreviationSet::default();
            set.add(literal("gco", "git checkout", Position::Command, &[]));
            set.add(literal("-C", "--color", Position::Anywhere, &[]));
            set.add(literal(
                "co",
                "checkout",
                Position::Anywhere,
                &["git", "hg"],
            ));
            set.add(literal("solo", "alone", Position::Anywhere, &[""]));

            // (token, position, command, matches)
            let cases = [
                ("gco", Position::Command, "", true),
                ("gco", Position::Anywhere, "echo", false),
                ("-C", Position::Command, "", true),
                ("-C", Position::Anywhere, "ls", true),
                ("co", Position::Anywhere, "git", true),
                ("co", Position::Anywhere, "hg", true),
                ("co", Position::Anywhere, "svn", false),
                ("co", Position::Anywhere, "", false),
                ("solo", Position::Anywhere, "", true),
                ("solo", Position::Anywhere, "git", false),
            ];
            for (token, position, command, matches) in cases {
                assert_eq!(
                    set.has_match(
                        &WString::from_str(token),
                        position,
                        &WString::from_str(command)
                    ),
                    matches,
                    "{token:?} at {position:?} after {command:?}"
                );
                assert_eq!(
                    replacements(&set, token, position, command).len(),
                    usize::from(matches),
                    "{token:?} at {position:?} after {command:?}"
                );
            }
        }

        /// Verifies: REQ-SHELL-282. Technique: state-transition. Oracle: specification.
        ///
        /// For command-specific abbreviations of one name, `--erase` and `--rename` act only on
        /// the one whose `--command` options are given, and the name stays known while another
        /// abbreviation holds it.
        #[test]
        fn erase_and_rename_pick_the_abbreviation_by_its_commands() {
            let mut set = AbbreviationSet::default();
            set.add(literal("co", "checkout", Position::Anywhere, &["git"]));
            set.add(literal("co", "update", Position::Anywhere, &["hg"]));
            let git = [L!("git").to_owned()];
            let hg = [L!("hg").to_owned()];

            assert!(!set.erase(L!("co"), &[]));
            assert!(set.erase(L!("co"), &git));
            assert!(set.has_name(L!("co")));
            assert_eq!(
                replacements(&set, "co", Position::Anywhere, "git"),
                Vec::<String>::new()
            );
            assert_eq!(
                replacements(&set, "co", Position::Anywhere, "hg"),
                ["update"]
            );

            set.rename(L!("co"), L!("up"), &hg);
            assert!(!set.has_name(L!("co")));
            assert!(set.has_name(L!("up")));
            assert_eq!(names(&set), ["up"]);
            assert!(set.erase(L!("up"), &hg));
            assert!(!set.has_name(L!("up")));
            assert!(set.list().is_empty());
        }

        /// Verifies: REQ-SHELL-281. Technique: partition, boundary. Oracle: specification.
        ///
        /// With `--set-cursor`, the first occurrence of the marker is erased from the expansion
        /// and the cursor goes where it stood; without the marker in the expansion, or without
        /// `--set-cursor`, the expansion is kept whole and the cursor is left to the default.
        #[test]
        fn the_set_cursor_marker_is_erased_and_places_the_cursor() {
            // (expansion, marker, expansion after, cursor relative to the word's start)
            let cases: &[(&str, Option<&str>, &str, Option<usize>)] = &[
                ("% | less", Some("%"), " | less", Some(0)),
                ("echo %; and %", Some("%"), "echo ; and %", Some(5)),
                ("for x\n!\nend", Some("!"), "for x\n\nend", Some(6)),
                ("a <> b", Some("<>"), "a  b", Some(2)),
                ("echo end%", Some("%"), "echo end", Some(8)),
                ("no marker", Some("%"), "no marker", None),
                ("% kept", None, "% kept", None),
            ];
            let range = SourceRange::new(4, 2);
            for &(expansion, marker, expected_text, expected_cursor) in cases {
                let replacement = Replacement::new(
                    range,
                    WString::from_str(expansion),
                    marker.map(WString::from_str),
                );
                assert_eq!(replacement.range, range);
                assert_eq!(replacement.text, WString::from_str(expected_text));
                assert_eq!(
                    replacement.cursor,
                    expected_cursor.map(|offset| offset + 4),
                    "expansion {expansion:?}"
                );
            }
        }

        /// Verifies: REQ-SHELL-282. Technique: scenario. Oracle: specification.
        ///
        /// The shell's one set keeps what is added through any of its accessors: a change made
        /// under the long-held lock is read by the others.
        #[test]
        fn the_shell_set_keeps_what_each_accessor_adds() {
            let _serial = serial();
            with_abbrs_mut(AbbreviationSet::clear);
            abbrs_get_set().add(literal("gco", "git checkout", Position::Command, &[]));
            with_abbrs_mut(|set| set.add(literal("gp", "git push", Position::Command, &[])));
            assert_eq!(with_abbrs(names), ["gco", "gp"]);
            assert!(with_abbrs(|set| set.has_name(L!("gco"))));
            abbrs_get_set().clear();
            assert!(with_abbrs(|set| set.list().is_empty()));
        }
    }
}
