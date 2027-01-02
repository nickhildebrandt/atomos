// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/reader/history_search.rs`; its items documented,
//! its `unwrap`s cut and tests of its search modes added.
//!
//! Encapsulation of the reader's history search functionality.

use std::collections::HashSet;
use std::ops::Range;
use std::sync::Arc;

use atomos_aosh_wcstringutil::ifind;

use crate::history::{self, History, HistorySearch, SearchDirection, SearchType};
use crate::parse_constants::SourceRange;
use crate::prelude::*;
use crate::tokenizer::{TokFlags, TokenType, Tokenizer};

/// Return the search flags for `query`: the search ignores case unless the query has an uppercase
/// character, so that the history search and the history pager match case the same way.
pub(super) fn smartcase_flags(query: &wstr) -> history::SearchFlags {
    if query == query.to_lowercase() {
        history::SearchFlags {
            ignore_case: true,
            ..Default::default()
        }
    } else {
        history::SearchFlags::default()
    }
}

/// One match of a history search: the matching text and where the search string lies in it.
struct SearchMatch {
    /// The text of the match.
    text: WString,
    /// The offset of the current search string in this match.
    offset: usize,
}

impl SearchMatch {
    /// Create a match of `text` with the search string at `offset`.
    fn new(text: WString, offset: usize) -> Self {
        Self { text, offset }
    }
}

/// What a history search matches the search string against, which the reader picks from the
/// readline command that starts the search.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub(super) enum SearchMode {
    /// No search.
    #[default]
    Inactive,
    /// Searching by line.
    Line,
    /// Searching by prefix.
    Prefix,
    /// Searching by token.
    Token,
    /// Searching by the last token of the command.
    LastToken,
}

/// Encapsulation of the reader's history search functionality.
#[derive(Default)]
pub(super) struct ReaderHistorySearch {
    /// The type of search performed.
    mode: SearchMode,

    /// Our history search itself.
    search: Option<HistorySearch>,

    /// The ordered list of matches. This may grow long.
    matches: Vec<SearchMatch>,

    /// A set of new items to skip, corresponding to `matches` and anything added in `add_skip()`.
    skips: HashSet<WString>,

    /// Index into our matches list.
    match_index: usize,

    /// The offset of the current token in the command line. Only non-zero for a token search.
    token_offset: usize,
}

impl ReaderHistorySearch {
    /// Return whether a history search is under way, so that the reader knows whether its keys
    /// move through the matches.
    pub(super) fn active(&self) -> bool {
        self.mode != SearchMode::Inactive
    }

    /// Return whether the search matches tokens rather than whole lines, so that the reader
    /// replaces only the token under the cursor.
    pub(super) fn by_token(&self) -> bool {
        matches!(self.mode, SearchMode::Token | SearchMode::LastToken)
    }

    /// Return whether the search matches whole lines.
    #[expect(
        dead_code,
        reason = "fish keeps this query beside the other modes' for completeness; no caller \
                  asks it yet"
    )]
    pub(super) fn by_line(&self) -> bool {
        self.mode == SearchMode::Line
    }

    /// Return whether the search matches line prefixes, so that the reader can put the cursor
    /// after the typed prefix when it shows a match.
    pub(super) fn by_prefix(&self) -> bool {
        self.mode == SearchMode::Prefix
    }

    /// Return the mode of the current search, so that the reader can tell whether a search
    /// command starts a search of another kind.
    pub(super) fn mode(&self) -> SearchMode {
        self.mode
    }

    /// Move the history search in the given direction `dir`.
    pub(super) fn move_in_direction(&mut self, dir: SearchDirection) -> bool {
        match dir {
            SearchDirection::Forward => self.move_forwards(),
            SearchDirection::Backward => self.move_backwards(),
        }
    }

    /// Go to the oldest match (last match) of the search.
    pub(super) fn go_to_oldest(&mut self) {
        if self.matches.is_empty() {
            return;
        }
        self.match_index = self.matches.len() - 1;
    }

    /// Go to the youngest match (original search string) of the search.
    pub(super) fn go_to_present(&mut self) {
        self.match_index = 0;
    }

    /// Return the current search result.
    ///
    /// # Panics
    ///
    /// Panics when no search is active, as there is no match then.
    pub(super) fn current_result(&self) -> &wstr {
        &self.matches[self.match_index].text
    }

    /// Return the string we are searching for.
    ///
    /// # Panics
    ///
    /// Panics when no search was started since the last reset.
    pub(super) fn search_string(&self) -> &wstr {
        self.search().original_term()
    }

    /// Return the range of the current match in the command line.
    ///
    /// # Panics
    ///
    /// Panics when no search is active.
    pub(super) fn search_result_range(&self) -> Range<usize> {
        assert!(self.active());
        self.token_offset..self.token_offset + self.matches[self.match_index].text.len()
    }

    /// Return the range of the original search string in the new command line.
    pub(super) fn search_range_if_active(&self) -> Option<SourceRange> {
        if !self.active() || self.is_at_present() {
            return None;
        }
        Some(SourceRange::new(
            self.token_offset + self.matches[self.match_index].offset,
            self.search_string().len(),
        ))
    }

    /// Return whether we are at the youngest match (original search string) in our search.
    pub(super) fn is_at_present(&self) -> bool {
        self.match_index == 0
    }

    /// Add an item to skip, so that the search does not offer it again.
    /// Return true if it was added, false if already present.
    pub(super) fn add_skip(&mut self, s: WString) -> bool {
        self.skips.insert(s)
    }

    /// Drop the current match after its history item was deleted, and move to the next older
    /// match, so that the search goes on without the deleted item.
    ///
    /// # Panics
    ///
    /// Panics when the search is at the present (the original search string), which is no
    /// history item.
    pub(super) fn handle_deletion(&mut self) {
        assert!(!self.is_at_present());
        self.matches.remove(self.match_index);
        self.match_index -= 1;
        self.search_mut().prepare_to_search_after_deletion();
        self.move_backwards();
    }

    /// Reset, beginning a new line or token mode search.
    ///
    /// # Panics
    ///
    /// Panics when `mode` is [`SearchMode::Inactive`]; [`Self::reset`] ends a search.
    pub(super) fn reset_to_mode(
        &mut self,
        text: WString,
        hist: Arc<History>,
        mode: SearchMode,
        token_offset: usize,
    ) {
        assert_ne!(
            mode,
            SearchMode::Inactive,
            "mode cannot be inactive in this setter"
        );
        self.skips = HashSet::from([text.clone()]);
        self.matches = vec![SearchMatch::new(text.clone(), 0)];
        self.match_index = 0;
        self.mode = mode;
        self.token_offset = token_offset;
        let flags = history::SearchFlags {
            no_dedup: true,
            ..smartcase_flags(&text)
        };
        // We can skip dedup in `HistorySearch` because we do it ourselves in `skips`.
        self.search = Some(HistorySearch::new_with(
            hist,
            text,
            if self.by_prefix() {
                SearchType::Prefix
            } else {
                SearchType::Contains
            },
            flags,
            0,
        ));
    }

    /// Reset to inactive search.
    pub(super) fn reset(&mut self) {
        self.matches.clear();
        self.skips.clear();
        self.match_index = 0;
        self.mode = SearchMode::Inactive;
        self.token_offset = 0;
        self.search = None;
    }

    /// Adds the given match if we haven't seen it before.
    fn add_if_new(&mut self, search_match: SearchMatch) {
        if self.add_skip(search_match.text.clone()) {
            self.matches.push(search_match);
        }
    }

    /// Attempt to append matches from the current history item.
    /// Return true if something was appended.
    fn append_matches_from_search(&mut self) -> bool {
        let icase = self.search().ignores_case();
        let find = |haystack: &wstr, needle: &wstr| -> Option<usize> {
            if icase {
                ifind(haystack, needle, false)
            } else {
                haystack.find(needle)
            }
        };
        let before = self.matches.len();
        let text = self.search().current_string();
        let needle = self.search_string();
        if matches!(self.mode, SearchMode::Line | SearchMode::Prefix) {
            let Some(offset) = find(text, needle) else {
                unreachable!(
                    "a line or prefix search only stops on a history item holding its search \
                     string"
                );
            };
            self.add_if_new(SearchMatch::new(text.to_owned(), offset));
        } else if matches!(self.mode, SearchMode::Token | SearchMode::LastToken) {
            let mut tok = Tokenizer::new(
                text,
                TokFlags {
                    accept_unfinished: true,
                    ..Default::default()
                },
            );

            let mut local_tokens = vec![];
            while let Some(token) = tok.next() {
                if token.type_ != TokenType::String {
                    continue;
                }
                let text = tok.text_of(&token);
                if let Some(offset) = find(text, needle) {
                    local_tokens.push(SearchMatch::new(text.to_owned(), offset));
                }
            }

            // Make sure tokens are added in reverse order. See fish-shell issue 5150
            for tok in local_tokens.into_iter().rev() {
                self.add_if_new(tok);
                if self.mode == SearchMode::LastToken {
                    break;
                }
            }
        }
        self.matches.len() > before
    }

    /// Move to the next younger match, returning whether there was one.
    fn move_forwards(&mut self) -> bool {
        // Try to move within our previously discovered matches.
        if self.match_index > 0 {
            self.match_index -= 1;
            true
        } else {
            false
        }
    }

    /// Move to the next older match, searching the history for more matches when the known ones
    /// are used up, and return whether there was one.
    fn move_backwards(&mut self) -> bool {
        // Try to move backwards within our previously discovered matches.
        if self.match_index + 1 < self.matches.len() {
            self.match_index += 1;
            return true;
        }

        // Add more items from our search.
        while self
            .search_mut()
            .go_to_next_match(SearchDirection::Backward)
        {
            if self.append_matches_from_search() {
                self.match_index += 1;
                assert!(
                    self.match_index < self.matches.len(),
                    "Should have found more matches"
                );
                return true;
            }
        }

        // Here we failed to go backwards past the last history item.
        false
    }

    /// Return the history search of the search under way.
    fn search(&self) -> &HistorySearch {
        let Some(search) = self.search.as_ref() else {
            unreachable!("the search is only read while active, and reset_to_mode sets it");
        };
        search
    }

    /// Return the history search of the search under way, for moving it.
    fn search_mut(&mut self) -> &mut HistorySearch {
        let Some(search) = self.search.as_mut() else {
            unreachable!("the search is only moved while active, and reset_to_mode sets it");
        };
        search
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::super::Reader;
    use super::super::tests::{with_cursor_marked, with_reader};
    use super::{ReaderHistorySearch, SearchMode, smartcase_flags};
    use crate::history::{History, SearchDirection};
    use crate::input::ReadlineCmd;
    use crate::prelude::*;
    use crate::tty_handoff::XTVERSION;

    /// Empties the reader's history and adds `items` to it, oldest first, so
    /// that the last one is the newest. It also gives the terminal's version
    /// the empty answer the shell assumes when the terminal sends none, which
    /// the reader's painting (as on a flash) reads.
    fn fill_history(reader: &Reader<'_>, items: &[&str]) -> Arc<History> {
        XTVERSION.get_or_init(WString::new);
        reader.history.clear();
        for item in items {
            reader.history.add_commandline(WString::from_str(item));
        }
        reader.history.clone()
    }

    /// Starts a search of `mode` for `text` in a history of `items` (oldest
    /// first) and gives every match a backward search reaches, newest first.
    fn all_matches(items: &[&str], text: &str, mode: SearchMode) -> Vec<String> {
        with_reader("", |reader| {
            let history = fill_history(reader, items);
            let mut search = ReaderHistorySearch::default();
            search.reset_to_mode(WString::from_str(text), history, mode, 0);
            let mut found = vec![];
            while search.move_in_direction(SearchDirection::Backward) {
                found.push(search.current_result().to_string());
            }
            found
        })
    }

    /// Runs `commands` on a reader whose history holds `items` (oldest first)
    /// and whose command line is `before` (the cursor at `^`), and gives the
    /// command line after them with `^` at the cursor.
    fn searched(items: &[&str], before: &str, commands: &[ReadlineCmd]) -> String {
        with_reader(before, |reader| {
            fill_history(reader, items);
            for &command in commands {
                reader.handle_readline_command(command);
            }
            with_cursor_marked(reader)
        })
    }

    /// Verifies: REQ-SHELL-276. Technique: partition. Oracle: invariant.
    ///
    /// A search string without an uppercase letter ignores case, and one with
    /// an uppercase letter matches case (the docs are silent on the search's
    /// case; this proves the two partitions the reader's searches share).
    #[test]
    fn smartcase_ignores_case_only_for_a_lowercase_search_string() {
        for (query, ignore_case) in [("", true), ("echo", true), ("Echo", false), ("ECHO", false)] {
            assert_eq!(
                smartcase_flags(&WString::from_str(query)).ignore_case,
                ignore_case,
                "{query:?}"
            );
        }
    }

    /// Verifies: REQ-SHELL-276. Technique: state-transition. Oracle: specification.
    ///
    /// A line search moves back through the items holding its text, newest
    /// first and each text once, stops at the oldest, and moving forward past
    /// the newest gives the original text back.
    #[test]
    fn a_line_search_walks_back_through_distinct_matches_and_forward_to_the_original() {
        with_reader("", |reader| {
            let history = fill_history(reader, &["echo alpha", "ls", "echo beta", "echo alpha"]);
            let mut search = ReaderHistorySearch::default();
            assert!(!search.active());
            assert_eq!(search.search_range_if_active(), None);
            search.reset_to_mode(L!("echo").to_owned(), history, SearchMode::Line, 0);
            assert!(search.active());
            assert_eq!(search.mode(), SearchMode::Line);
            assert!(!search.by_token());
            assert!(!search.by_prefix());
            assert!(search.is_at_present());
            assert_eq!(search.current_result(), L!("echo"));
            assert_eq!(search.search_string(), L!("echo"));
            assert_eq!(search.search_range_if_active(), None);

            assert!(search.move_in_direction(SearchDirection::Backward));
            assert_eq!(search.current_result(), L!("echo alpha"));
            assert!(!search.is_at_present());
            assert_eq!(search.search_result_range(), 0..10);
            let range = search.search_range_if_active().unwrap();
            assert_eq!((range.start(), range.length()), (0, 4));
            assert!(search.move_in_direction(SearchDirection::Backward));
            assert_eq!(search.current_result(), L!("echo beta"));
            // The oldest "echo alpha" repeats the newest, so the search ends here.
            assert!(!search.move_in_direction(SearchDirection::Backward));
            assert_eq!(search.current_result(), L!("echo beta"));

            assert!(search.move_in_direction(SearchDirection::Forward));
            assert_eq!(search.current_result(), L!("echo alpha"));
            assert!(search.move_in_direction(SearchDirection::Forward));
            assert_eq!(search.current_result(), L!("echo"));
            assert!(!search.move_in_direction(SearchDirection::Forward));

            search.go_to_oldest();
            assert_eq!(search.current_result(), L!("echo beta"));
            search.go_to_present();
            assert_eq!(search.current_result(), L!("echo"));

            search.reset();
            assert!(!search.active());
            assert_eq!(search.mode(), SearchMode::Inactive);
            // With no matches, going to the oldest leaves the search where it is.
            search.go_to_oldest();
            assert!(search.is_at_present());
        });
    }

    /// Verifies: REQ-SHELL-276. Technique: partition, decision-table. Oracle: specification.
    ///
    /// Each search mode finds what `bind` documents for it: lines containing
    /// the text, lines starting with it, matching arguments, or the last
    /// matching argument of each item; the text itself and repeats are skipped.
    #[test]
    fn each_search_mode_finds_the_items_or_arguments_bind_documents() {
        let cases: &[(&[&str], &str, SearchMode, &[&str])] = &[
            (
                &["dec x", "echo"],
                "ec",
                SearchMode::Line,
                &["echo", "dec x"],
            ),
            (&["dec x", "echo"], "ec", SearchMode::Prefix, &["echo"]),
            (&["echo"], "echo", SearchMode::Line, &[]),
            (&["ECHO Loud"], "echo", SearchMode::Line, &["ECHO Loud"]),
            (&["echo loud"], "Echo", SearchMode::Line, &[]),
            (&["Echo x", "echo y"], "Echo", SearchMode::Line, &["Echo x"]),
            (
                &["cp main.rs mail.rs"],
                "ma",
                SearchMode::Token,
                &["mail.rs", "main.rs"],
            ),
            (
                &["cp main.rs mail.rs"],
                "ma",
                SearchMode::LastToken,
                &["mail.rs"],
            ),
            (
                &["ls main", "cat main"],
                "mai",
                SearchMode::Token,
                &["main"],
            ),
            (&["echo Loud"], "loud", SearchMode::Token, &["Loud"]),
            (
                &["echo a; echo b"],
                ";",
                SearchMode::Line,
                &["echo a; echo b"],
            ),
            (&["echo a; echo b"], ";", SearchMode::Token, &[]),
        ];
        for &(items, text, mode, expected) in cases {
            assert_eq!(
                all_matches(items, text, mode),
                expected,
                "{items:?} {text:?} {mode:?}"
            );
        }
    }

    /// Verifies: REQ-SHELL-276. Technique: boundary. Oracle: specification.
    ///
    /// A token search places its match at the token's offset in the command
    /// line, and the search text where it lies in the matched argument.
    #[test]
    fn a_token_match_lies_at_the_token_offset_of_the_command_line() {
        with_reader("", |reader| {
            let history = fill_history(reader, &["echo remain"]);
            let mut search = ReaderHistorySearch::default();
            search.reset_to_mode(L!("ma").to_owned(), history, SearchMode::Token, 4);
            assert!(search.by_token());
            assert!(search.move_in_direction(SearchDirection::Backward));
            assert_eq!(search.current_result(), L!("remain"));
            assert_eq!(search.search_result_range(), 4..10);
            let range = search.search_range_if_active().unwrap();
            assert_eq!((range.start(), range.length()), (6, 2));
        });
    }

    /// Verifies: REQ-SHELL-276. Technique: partition. Oracle: specification.
    ///
    /// A text added as a skip is not offered by the search, and adding it a
    /// second time reports that it was there already.
    #[test]
    fn a_skipped_text_is_not_offered_by_the_search() {
        with_reader("", |reader| {
            let history = fill_history(reader, &["echo a", "echo b"]);
            let mut search = ReaderHistorySearch::default();
            search.reset_to_mode(L!("echo").to_owned(), history, SearchMode::Line, 0);
            assert!(search.add_skip(L!("echo b").to_owned()));
            assert!(!search.add_skip(L!("echo b").to_owned()));
            assert!(search.move_in_direction(SearchDirection::Backward));
            assert_eq!(search.current_result(), L!("echo a"));
            assert!(!search.move_in_direction(SearchDirection::Backward));
        });
    }

    /// Verifies: REQ-SHELL-276. Technique: state-transition. Oracle: specification.
    ///
    /// The history search commands replace the command line by the previous
    /// or next match of their kind, stay at the oldest, restore the original
    /// text past the newest, and leave a line with no match as it is.
    #[test]
    fn history_search_commands_replace_the_line_by_the_match_of_their_kind() {
        use ReadlineCmd::{
            HistoryLastTokenSearchBackward as LastTokenBackward,
            HistoryPrefixSearchBackward as PrefixBackward,
            HistoryPrefixSearchForward as PrefixForward, HistorySearchBackward as Backward,
            HistorySearchForward as Forward, HistoryTokenSearchBackward as TokenBackward,
            HistoryTokenSearchForward as TokenForward,
        };
        let three: &[&str] = &["echo alpha", "ls", "echo beta"];
        let prefixed: &[&str] = &["dec x", "echo"];
        let arguments: &[&str] = &["cp main.rs mail.rs"];
        let cases: &[(&[&str], &str, &[ReadlineCmd], &str)] = &[
            (three, "echo^", &[Backward], "echo beta^"),
            (three, "echo^", &[Backward, Backward], "echo alpha^"),
            (
                three,
                "echo^",
                &[Backward, Backward, Backward],
                "echo alpha^",
            ),
            (three, "echo^", &[Backward, Backward, Forward], "echo beta^"),
            (three, "echo^", &[Backward, Forward], "echo^"),
            (three, "echo^", &[Forward], "echo^"),
            (three, "zzz^", &[Backward], "zzz^"),
            (prefixed, "ec^", &[PrefixBackward], "ec^ho"),
            (prefixed, "ec^", &[PrefixBackward, PrefixBackward], "ec^ho"),
            (prefixed, "ec^", &[PrefixBackward, PrefixForward], "ec^"),
            (prefixed, "ec^", &[Backward, Backward], "dec x^"),
            (arguments, "ls ma^", &[TokenBackward], "ls mail.rs^"),
            (
                arguments,
                "ls ma^",
                &[TokenBackward, TokenBackward],
                "ls main.rs^",
            ),
            (
                arguments,
                "ls ma^",
                &[TokenBackward, TokenBackward, TokenForward],
                "ls mail.rs^",
            ),
            (
                arguments,
                "ls ma^",
                &[LastTokenBackward, LastTokenBackward],
                "ls mail.rs^",
            ),
        ];
        for &(items, before, commands, after) in cases {
            assert_eq!(
                searched(items, before, commands),
                after,
                "{items:?} {before:?} {commands:?}"
            );
        }
    }

    /// Verifies: REQ-SHELL-277. Technique: state-transition. Oracle: specification.
    ///
    /// `history-delete` during a history search deletes the shown item from
    /// the history, and the search goes on to the next older match.
    #[test]
    fn history_delete_in_a_search_deletes_the_item_and_shows_the_next_older() {
        with_reader("echo^", |reader| {
            let history = fill_history(reader, &["echo one", "echo two", "echo three"]);
            reader.handle_readline_command(ReadlineCmd::HistorySearchBackward);
            assert_eq!(with_cursor_marked(reader), "echo three^");
            reader.handle_readline_command(ReadlineCmd::HistoryDelete);
            assert_eq!(with_cursor_marked(reader), "echo two^");
            assert_eq!(
                history.get_history(),
                [L!("echo two").to_owned(), L!("echo one").to_owned()]
            );
        });
    }
}
