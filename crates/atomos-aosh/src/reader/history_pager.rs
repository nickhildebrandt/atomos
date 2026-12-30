// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/reader/reader.rs`; the history pager split from
//! the reader, its message look-up cut, without `unwrap`, and tested; English
//! only.
//!
//! The history pager: searching the history into the pager.

use std::{cmp, ops::Range, sync::Arc};

use atomos_aosh_wcstringutil::StringFuzzyMatch;

use super::{Reader, ReaderData};
use super::{history_search::smartcase_flags, iothreads};
use crate::{
    complete::{CompleteFlags, Completion, ReplacementScope, WantsEscaping},
    history::{History, HistorySearch, SearchDirection, SearchType},
    pager::SelectionMotion,
    parse_util::contains_wildcards,
    prelude::*,
    termsize::termsize_last,
};

/// One page of history items found for the history pager's search, handed from the background
/// thread back to the reader to be shown.
pub(super) struct HistoryPagerResult {
    /// The history items found, as completions that replace the whole line.
    matched_commands: Vec<Completion>,
    /// The range of history indices the page covers.
    range: Range<usize>,
    /// The history index of the first item shown.
    first_shown: usize,
    /// The selection motion to apply once the page is shown.
    motion: Option<SelectionMotion>,
}

/// Why the history pager is filled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HistoryPagerInvocation {
    /// A new search, from the newest item, after the search term changed.
    Anew,
    /// The next or previous page of the current search.
    Advance,
    /// The current page again, after an item was deleted from the history, keeping the
    /// selection.
    Refresh,
}

/// Searches the history for one page of the history pager: the items that match the search
/// string, starting from the history index in the direction. A search with no glob match and
/// no wildcards is tried again as a subsequence search, and a search that finds nothing starts
/// again from the oldest item.
pub(super) fn history_pager_search(
    history: &Arc<History>,
    direction: SearchDirection,
    motion: Option<SelectionMotion>,
    history_index: usize,
    search_string: &wstr,
) -> HistoryPagerResult {
    // Limit the number of elements to half the screen like we do for completions
    // Note that this is imperfect because we could have a multi-column layout.
    //
    // We can still push fish further upward in case the first entry is multiline,
    // but that can't really be helped.
    // (subtract 2 for the search line and the prompt)
    let page_size = cmp::max((termsize_last().height() / 2).saturating_sub(2), 12);
    let mut completions = Vec::with_capacity(page_size);
    let new_search = |search_type| {
        HistorySearch::new_with(
            history.clone(),
            search_string.to_owned(),
            search_type,
            smartcase_flags(search_string),
            history_index,
        )
    };
    let mut search = new_search(SearchType::ContainsGlob);
    if !search.go_to_next_match(direction) && !contains_wildcards(search_string) {
        // If there were no matches, and the user is not intending for
        // wildcard search, try again with subsequence search.
        search = new_search(SearchType::ContainsSubsequence);
        search.go_to_next_match(direction);
    }
    // When searching, first we need to find the element before first shown.
    search.search_forward(match direction {
        SearchDirection::Forward => page_size,
        SearchDirection::Backward => 0,
    });
    let first_index = search.current_index();
    let mut next_match_found = search.go_to_next_match(SearchDirection::Backward);
    let first_shown = search.current_index();
    while completions.len() < page_size && next_match_found {
        let item = search.current_item();
        completions.push(Completion::new(
            item.str().to_owned(),
            L!("").to_owned(),
            StringFuzzyMatch::exact_match(),
            CompleteFlags {
                replaces: Some(ReplacementScope::Line),
                wants_escaping: WantsEscaping::No,
                dont_sort: true,
                ..Default::default()
            },
        ));
        next_match_found = search.go_to_next_match(SearchDirection::Backward);
    }
    let last_index = search.current_index();
    let range = first_index..last_index;
    if completions.is_empty() && range != (0..history.size() + 1) {
        history_pager_search(
            history,
            SearchDirection::Forward,
            Some(SelectionMotion::Prev),
            history.size() + 1,
            search_string,
        )
    } else {
        HistoryPagerResult {
            matched_commands: completions,
            range,
            first_shown,
            motion,
        }
    }
}

impl ReaderData {
    /// Starts a search for a page of the history pager on the background thread; the reader
    /// shows the page when the search completes.
    ///
    /// # Panics
    ///
    /// Panics when a new search does not go backward, and when a page is advanced or refreshed
    /// while the history pager is closed.
    pub(super) fn fill_history_pager(
        &mut self,
        why: HistoryPagerInvocation,
        motion: Option<SelectionMotion>,
        mut direction: SearchDirection, /* = Backward */
    ) {
        let index;
        let mut old_pager_index = None;
        match why {
            HistoryPagerInvocation::Anew => {
                assert_eq!(direction, SearchDirection::Backward);
                index = 0;
            }
            HistoryPagerInvocation::Advance => {
                let Some(history_pager) = self.history_pager.as_ref() else {
                    unreachable!("the history pager is advanced only while it is open");
                };
                index = match direction {
                    SearchDirection::Forward => history_pager.start + 1,
                    SearchDirection::Backward => history_pager.end - 1,
                }
            }
            HistoryPagerInvocation::Refresh => {
                // Make backward search from current position
                let Some(history_pager) = self.history_pager.as_ref() else {
                    unreachable!("the history pager is refreshed only while it is open");
                };
                direction = SearchDirection::Backward;
                index = history_pager.start;
                old_pager_index = self.pager.selected_completion_index();
            }
        }
        let search_term = self.pager.search_field_line.text().to_owned();
        // Get a performer that produces the history pager result.
        let history = self.history.clone();
        let performer = move || -> iothreads::Callback {
            let result = history_pager_search(&history, direction, motion, index, &search_term);
            Box::new(move |r: &mut Reader| {
                r.fill_history_pager_complete(result, why, old_pager_index);
            })
        };
        self.debouncers.history_pager.perform(performer);
    }
}

impl Reader<'_> {
    /// Shows a page the history pager's search found, unless the pager was closed meanwhile;
    /// on a refresh it keeps the selection where it was.
    ///
    /// # Panics
    ///
    /// Panics when the page's range of history indices is empty.
    pub(super) fn fill_history_pager_complete(
        &mut self,
        result: HistoryPagerResult,
        why: HistoryPagerInvocation,
        old_pager_index: Option<usize>,
    ) {
        let history_size = self.history.size();
        let Some(history_pager) = self.history_pager.as_mut() else {
            return; // Pager has been closed.
        };
        assert!(result.range.start < result.range.end);
        *history_pager = result.range;
        self.pager.extra_progress_text =
            if !result.matched_commands.is_empty() && *history_pager != (0..history_size + 1) {
                sprintf!(
                    "Items %u to %u of %u",
                    match history_pager.start {
                        0 => 1,
                        _ => result.first_shown,
                    },
                    history_pager.end - 1,
                    history_size
                )
            } else {
                L!("").to_owned()
            };
        self.pager.set_completions(&result.matched_commands, false);
        if why == HistoryPagerInvocation::Refresh {
            self.pager.set_selected_completion_index(old_pager_index);
            self.pager_selection_changed();
        }
        if let Some(motion) = result.motion {
            self.select_completion_in_direction(motion, true);
        }
        self.super_highlight_me_plenty();
        self.layout_and_repaint(L!("history-pager"));
    }
}

#[cfg(test)]
mod tests {

    use super::super::Reader;
    use super::super::tests::{background_result, with_cursor_marked, with_reader};
    use super::{HistoryPagerInvocation, history_pager_search};
    use crate::history::SearchDirection;
    use crate::input::ReadlineCmd;
    use crate::pager::SelectionMotion;
    use crate::prelude::*;
    use crate::tty_handoff::XTVERSION;

    /// Empties the reader's history and adds `items` to it, oldest first; it also gives the
    /// terminal's version the empty answer the shell assumes when the terminal sends none, which
    /// the reader's painting reads.
    fn fill_history(reader: &Reader<'_>, items: &[String]) {
        XTVERSION.get_or_init(WString::new);
        reader.history.clear();
        for item in items {
            reader.history.add_commandline(WString::from_str(item));
        }
    }

    /// The history items `items`, as owned strings.
    fn owned(items: &[&str]) -> Vec<String> {
        items.iter().map(ToString::to_string).collect()
    }

    /// Searches a history of `items` (oldest first) for one page of `search_string` going
    /// `direction` from `history_index`, and gives the texts found, the page's range of history
    /// indices, and the index of the first item shown.
    fn page(
        items: &[String],
        direction: SearchDirection,
        history_index: usize,
        search_string: &str,
    ) -> (Vec<String>, std::ops::Range<usize>, usize) {
        with_reader("", |reader| {
            fill_history(reader, items);
            let result = history_pager_search(
                &reader.history,
                direction,
                None,
                history_index,
                &WString::from_str(search_string),
            );
            (
                result
                    .matched_commands
                    .iter()
                    .map(|completion| completion.completion.to_string())
                    .collect(),
                result.range,
                result.first_shown,
            )
        })
    }

    /// Verifies: REQ-SHELL-277. Technique: partition. Oracle: specification.
    ///
    /// The pager's search finds the items containing the search string newest first and each
    /// once, by a wildcard pattern where it has one, by the letters in order where the string
    /// matches no item whole, and ignoring case only for a lowercase string.
    #[test]
    fn the_history_pager_finds_matching_items_newest_first() {
        let items = owned(&["echo a", "ls", "echo b", "ECHO C", "echo a"]);
        let cases: &[(&str, &[&str])] = &[
            ("echo", &["echo a", "ECHO C", "echo b"]),
            ("ECHO", &["ECHO C"]),
            ("eb", &["echo b"]),
            ("ec*b", &["echo b"]),
            ("zz*", &[]),
            ("zzz", &[]),
            ("", &["echo a", "ECHO C", "echo b", "ls"]),
        ];
        for &(search_string, expected) in cases {
            assert_eq!(
                page(&items, SearchDirection::Backward, 0, search_string).0,
                expected,
                "{search_string:?}"
            );
        }
    }

    /// Verifies: REQ-SHELL-277. Technique: boundary. Oracle: relation.
    ///
    /// A long history is shown page by page: the next older page starts right after the
    /// newest one, the newer page from it is the newest one again, the pages together hold every
    /// match newest first, and a page past the oldest item starts again from the oldest.
    #[test]
    fn history_pages_join_into_every_match_newest_first() {
        let items: Vec<String> = (1..=40).map(|number| format!("item {number}")).collect();
        let all: Vec<String> = items.iter().rev().cloned().collect();
        let (newest, newest_range, newest_first_shown) =
            page(&items, SearchDirection::Backward, 0, "item");
        assert!(newest.len() >= 12 && newest.len() < all.len());
        assert_eq!(newest, all[..newest.len()]);
        assert_eq!(newest_range.start, 0);
        assert_eq!(newest_first_shown, 1);
        let (older, older_range, _) = page(
            &items,
            SearchDirection::Backward,
            newest_range.end - 1,
            "item",
        );
        assert_eq!(older, all[newest.len()..newest.len() + older.len()]);
        let (newer, newer_range, _) = page(
            &items,
            SearchDirection::Forward,
            older_range.start + 1,
            "item",
        );
        assert_eq!((newer, newer_range), (newest, newest_range));
        // Past the oldest item, the search starts again from the oldest page.
        let (wrapped, _, _) = page(&items, SearchDirection::Backward, items.len(), "item");
        assert_eq!(wrapped.last().map(String::as_str), Some("item 1"));
    }

    /// Hands the reader the page its history pager's search found on the background thread,
    /// once the thread signals it, waiting `Timeout::Answer` at most.
    fn finish_search(reader: &mut Reader<'_>) {
        let callback = background_result(&mut reader.debouncers, |debouncers| {
            &mut debouncers.history_pager
        });
        callback(reader);
    }

    /// The text of the history pager's selected item, if any.
    fn selected(reader: &Reader<'_>) -> Option<String> {
        reader
            .pager
            .selected_completion(&reader.current_page_rendering)
            .map(|completion| completion.completion.to_string())
    }

    /// Verifies: REQ-SHELL-277. Technique: scenario. Oracle: specification.
    ///
    /// `history-pager` shows the items matching the command line with the newest selected, and
    /// `history-pager-delete` deletes the selected item from the history and shows the rest.
    #[test]
    fn the_history_pager_shows_matches_and_deletes_the_selected_item() {
        with_reader("echo^", |reader| {
            fill_history(reader, &owned(&["echo a", "ls", "echo b"]));
            reader.handle_readline_command(ReadlineCmd::HistoryPager);
            finish_search(reader);
            assert!(reader.history_pager.is_some());
            assert!(!reader.pager.is_empty());
            assert_eq!(selected(reader).as_deref(), Some("echo b"));
            assert_eq!(reader.pager.extra_progress_text, L!(""));
            assert_eq!(with_cursor_marked(reader), "echo b^");

            reader.handle_readline_command(ReadlineCmd::HistoryPagerDelete);
            finish_search(reader);
            assert_eq!(
                reader.history.get_history(),
                [L!("ls").to_owned(), L!("echo a").to_owned()]
            );
            assert_eq!(selected(reader).as_deref(), Some("echo a"));
        });
    }

    /// Verifies: REQ-SHELL-277. Technique: state-transition. Oracle: relation.
    ///
    /// `history-pager` pressed again shows the next older page with its place in the history,
    /// and `pager-toggle-search` goes back to the newer page as it was shown first.
    #[test]
    fn the_history_pager_pages_back_and_forth_in_time() {
        with_reader("item^", |reader| {
            let items: Vec<String> = (1..=40).map(|number| format!("item {number}")).collect();
            fill_history(reader, &items);
            reader.handle_readline_command(ReadlineCmd::HistoryPager);
            finish_search(reader);
            let newest = reader.pager.extra_progress_text.to_string();
            assert!(newest.starts_with("Items 1 to "), "{newest:?}");
            assert!(newest.ends_with(" of 40"), "{newest:?}");
            assert_eq!(selected(reader).as_deref(), Some("item 40"));

            reader.handle_readline_command(ReadlineCmd::HistoryPager);
            finish_search(reader);
            let older = reader.pager.extra_progress_text.to_string();
            assert!(!older.starts_with("Items 1 to "), "{older:?}");
            assert!(older.ends_with(" of 40"), "{older:?}");

            reader.handle_readline_command(ReadlineCmd::PagerToggleSearch);
            finish_search(reader);
            assert_eq!(reader.pager.extra_progress_text.to_string(), newest);
        });
    }

    /// Verifies: REQ-SHELL-277. Technique: state-transition. Oracle: invariant.
    ///
    /// A page found after the history pager was closed is not shown (the docs are silent on
    /// the background search; the oracle is that a closed pager stays closed).
    #[test]
    fn a_page_found_after_the_pager_closed_is_not_shown() {
        with_reader("echo^", |reader| {
            fill_history(reader, &owned(&["echo a"]));
            reader.history_pager = Some(0..1);
            reader.fill_history_pager(
                HistoryPagerInvocation::Anew,
                Some(SelectionMotion::Next),
                SearchDirection::Backward,
            );
            reader.history_pager = None;
            finish_search(reader);
            assert!(reader.pager.is_empty());
            assert_eq!(with_cursor_marked(reader), "echo^");
        });
    }
}
