// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-sidebar-item.c`, `src/editor-search-model.c`;
//! ported to Rust, matched by the desktop's one matching in place of GLib's case folding and
//! GtkSourceView's fuzzy match.
//!
//! The open popover's search: whether a recent document matches what a
//! person types, how well, and what of it to highlight -- GNOME Text
//! Editor's `_editor_sidebar_item_matches`
//! (src/editor-sidebar-item.c:557) and its search model's order
//! (`editor_search_model_refilter`, src/editor-search-model.c:232), matched
//! by the desktop's one matching (`atomos-matching`, decision 0205) in
//! place of GLib's case folding and GtkSourceView's fuzzy match.
//!
//! An entry is searched by two keywords, its title and its subtitle (the
//! directory it is in, written short by [`path::collapse`](crate::path)).
//! It matches where every word of the search matches one of them fuzzily --
//! its characters in order, anywhere -- and ranks by the better of the two
//! matches' [`Rank`]s: a match at a word's start, and a run of characters,
//! before letters scattered. The entries that match are listed best first,
//! those that rank alike in the order they had, as upstream's stable sort
//! keeps them.
//!
//! Upstream ranked a keyword the search starts above one that holds it,
//! and both above a fuzzy match, whose score counted the bytes skipped;
//! GtkSourceView looked a character beyond ASCII up by its low byte alone.
//! The one score here ranks a start, a word's start and a run by bonuses on
//! one scale, the same as the shell's search and every other list of the
//! desktop, and folds every character -- accents and compatibility forms
//! too, so that `cafe` finds `Caf\u{E9}.txt`. What is highlighted is what
//! matched ([`highlighted`]), not a second search of its own.

use std::cmp::Reverse;
use std::ops::Range;

use atomos_matching::{Candidate, Pattern, Rank};

/// An entry's keywords, its title and its subtitle, as the search matches
/// them, made once (upstream keeps them as the item's `keywords`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keywords {
    /// The title.
    title: Candidate,
    /// The subtitle.
    subtitle: Candidate,
}

impl Keywords {
    /// The keywords of an entry's title and subtitle.
    #[must_use]
    pub fn new(title: &str, subtitle: &str) -> Self {
        Self {
            title: Candidate::new(title),
            subtitle: Candidate::new(subtitle),
        }
    }

    /// How the entry ranks for a search: the better of its keywords'
    /// matches; none where neither matches.
    #[must_use]
    pub(crate) fn rank(&self, search: &Pattern) -> Option<Rank> {
        let title = search.fuzzy(&self.title).map(|found| found.rank());
        let subtitle = search.fuzzy(&self.subtitle).map(|found| found.rank());
        title.max(subtitle)
    }
}

/// The entries that match a search, best first, those that rank alike in
/// the order they were handed in; with no search, every entry in its
/// order.
pub fn ranked<'k, T>(
    entries: impl IntoIterator<Item = (T, &'k Keywords)>,
    search: Option<&Pattern>,
) -> Vec<T> {
    let Some(search) = search else {
        return entries.into_iter().map(|(entry, _)| entry).collect();
    };
    let mut ranked: Vec<(Reverse<Rank>, T)> = entries
        .into_iter()
        .filter_map(|(entry, keywords)| keywords.rank(search).map(|rank| (Reverse(rank), entry)))
        .collect();
    ranked.sort_by_key(|&(rank, _)| rank);
    ranked.into_iter().map(|(_, entry)| entry).collect()
}

/// The parts of `text` a search matches, in bytes, to highlight; none
/// where it does not match the text on its own, or there is no search.
#[must_use]
pub fn highlighted(text: &str, search: Option<&Pattern>) -> Vec<Range<usize>> {
    search
        .and_then(|search| search.fuzzy(&Candidate::new(text)))
        .map_or_else(Vec::new, |found| found.ranges().to_vec())
}

#[cfg(test)]
mod tests {
    use std::ops::Range;

    use atomos_matching::Pattern;

    use super::{Keywords, highlighted, ranked};

    /// The search of a typed text.
    fn search(typed: &str) -> Pattern {
        Pattern::new(typed).unwrap_or_else(|| panic!("{typed:?} has a word"))
    }

    #[test]
    fn an_entry_ranks_by_the_better_of_its_title_and_its_directory() {
        let by_title = Keywords::new("notes.txt", "~/Projects");
        let by_directory = Keywords::new("todo.md", "~/notes");
        assert!(by_title.rank(&search("notes")).is_some());
        assert!(by_directory.rank(&search("notes")).is_some());
        assert_eq!(Keywords::new("a.txt", "~/b").rank(&search("notes")), None);
        // A start in the title ranks above one inside the directory.
        assert!(
            by_title.rank(&search("notes"))
                > Keywords::new("x", "~/my-notes-x").rank(&search("notes"))
        );
        // Every word must match one keyword.
        assert_eq!(by_title.rank(&search("notes projects")), None);
        assert!(
            Keywords::new("todo notes.txt", "")
                .rank(&search("notes todo"))
                .is_some()
        );
    }

    #[test]
    fn entries_are_listed_best_first_and_alike_ones_in_their_order() {
        let keywords = [
            Keywords::new("other.txt", "~"),
            Keywords::new("readme.md", "~/two"),
            Keywords::new("a-readme.md", "~"),
            Keywords::new("readme.md", "~/one"),
        ];
        let entries = || {
            ["other", "two", "inside", "one"]
                .into_iter()
                .zip(keywords.iter())
        };
        assert_eq!(
            ranked(entries(), Some(&search("readme"))),
            ["two", "one", "inside"]
        );
        assert_eq!(ranked(entries(), None), ["other", "two", "inside", "one"]);
        assert_eq!(ranked(entries(), Some(&search("zzz"))), [] as [&str; 0]);
    }

    #[test]
    fn what_matched_is_highlighted_as_the_text_is_written() {
        assert_eq!(
            highlighted("Caf\u{E9}.txt", Some(&search("cafe"))),
            [Range { start: 0, end: 5 }]
        );
        assert_eq!(highlighted("README.md", Some(&search("rdm"))), [0..1, 3..5]);
        assert_eq!(highlighted("README.md", Some(&search("zzz"))), []);
        assert_eq!(highlighted("README.md", None), []);
    }
}
