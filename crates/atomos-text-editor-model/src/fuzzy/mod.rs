// SPDX-License-Identifier: GPL-3.0-or-later

//! Whether an entry of the open popover matches what a person types into
//! its search, and how well: GNOME Text Editor 51.0's
//! `_editor_sidebar_item_matches` (src/editor-sidebar-item.c:557) and the
//! search model's order (`editor_search_model_refilter`,
//! src/editor-search-model.c:232), with the fuzzy match it asks,
//! GtkSourceView 5's `gtk_source_completion_fuzzy_match`
//! (gtksourceview/gtksourcecompletion.c, LGPL-2.1-or-later), ported here.
//!
//! An entry is searched by two keywords, its title and its subtitle (the
//! directory it is in, written short by [`path::collapse`](crate::path)),
//! both folded as GLib folds case ([`casefold`]), as the search is. A
//! keyword the search starts scores 0, one that holds it 1, and one it
//! matches fuzzily the match's score and 2; the first keyword that starts
//! or holds the search decides, and otherwise the better fuzzy score. The
//! entries that match are listed by their score, those of one score in the
//! order they had, as upstream's stable sort keeps them.
//!
//! # The fuzzy match
//!
//! Each character of the search is looked for, in order, after the one
//! found before it, as itself or as its upper case; the first found is
//! taken. A character found right after the one before costs nothing, one
//! found further on twice the bytes skipped, and one more where the
//! character at the place looked from is the search character's upper
//! case; the bytes after the last character found are added at the end.
//! The lower the score, the better the match.
//!
//! GtkSourceView looks for a character with C's `strchr`, which takes one
//! byte: a character beyond ASCII was looked for as the low byte of its
//! code point, so `\u{672C}` was never found and `\u{E9}` was found inside
//! `\u{9000}`, the match going on from the middle of that character. Here
//! a character is looked for as itself. The scores, counted in bytes as
//! GtkSourceView counts them, are GtkSourceView's for every search of
//! ASCII.
//!
//! # Bounds
//!
//! Each keyword is matched in one pass over it, whatever the search: every
//! character of the search that is found takes at least one of the
//! keyword's. A keyword is kept to its first [`LONGEST_KEYWORD`] bytes,
//! more than a URI of the session holds; a search longer than any keyword
//! so kept can be, matches nothing, and is not folded.

mod case;

/// The longest keyword kept, in bytes: more than the longest URI a session
/// holds, so that no title or directory of the open popover is cut.
pub const LONGEST_KEYWORD: usize = 16 * 1024;

/// The most characters a folding makes of one byte: GLib folds the
/// two-byte `\u{390}` to three characters.
const FOLDED_PER_BYTE: usize = 2;

/// A text folded as GLib folds case for comparison (`g_utf8_casefold`):
/// `Stra\u{DF}e` and `STRASSE` both to `strasse`.
#[must_use]
pub fn casefold(text: &str) -> String {
    case::casefold(text)
}

/// GtkSourceView's fuzzy match of a search, folded, in a text: the score,
/// the lower the better, where every character of the search is found in
/// the text in order; none where one is not, or the text is empty.
#[must_use]
pub fn fuzzy_match(haystack: &str, casefold_needle: &str) -> Option<u32> {
    if haystack.is_empty() {
        return None;
    }
    let mut rest = haystack;
    let mut score: usize = 0;
    for character in casefold_needle.chars() {
        let upper = case::upper(character);
        let (offset, found) = rest
            .char_indices()
            .find(|&(_, candidate)| candidate == character || candidate == upper)?;
        score += 2 * offset;
        // GtkSourceView compares the byte at the place it looked from,
        // which as C's signed `char` equals no character beyond ASCII.
        if rest.as_bytes()[0].is_ascii() && char::from(rest.as_bytes()[0]) == upper {
            score += 1;
        }
        rest = &rest[offset + found.len_utf8()..];
    }
    Some(u32::try_from(score + rest.len()).unwrap_or(u32::MAX))
}

/// What a person typed into the open popover's search, folded. An empty
/// search is none: every entry is listed then, in its order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Search {
    /// The search folded, or none where it is longer than any keyword can
    /// be, and so matches nothing.
    folded: Option<String>,
}

impl Search {
    /// The search of a text; none where the text is empty.
    #[must_use]
    pub fn new(text: &str) -> Option<Self> {
        if text.is_empty() {
            return None;
        }
        // A character is at most four bytes, and folding makes no fewer
        // characters, so a text this long folds to more characters than a
        // keyword of `LONGEST_KEYWORD` bytes can fold to.
        let unmatchable = text.len() > 4 * FOLDED_PER_BYTE * LONGEST_KEYWORD;
        Some(Self {
            folded: (!unmatchable).then(|| casefold(text)),
        })
    }
}

/// An entry's keywords, its title and its subtitle, folded once (upstream
/// keeps them as the item's `keywords`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keywords {
    /// The title, folded.
    title: String,
    /// The subtitle, folded.
    subtitle: String,
}

impl Keywords {
    /// The keywords of an entry's title and subtitle, each kept to its
    /// first [`LONGEST_KEYWORD`] bytes.
    #[must_use]
    pub fn new(title: &str, subtitle: &str) -> Self {
        Self {
            title: casefold(kept(title)),
            subtitle: casefold(kept(subtitle)),
        }
    }

    /// How well the entry matches a search, the lower the better; none
    /// where it does not.
    #[must_use]
    pub fn score(&self, search: &Search) -> Option<u32> {
        let needle = search.folded.as_deref()?;
        let mut best = None;
        for keyword in [&self.title, &self.subtitle] {
            if keyword.starts_with(needle) {
                return Some(0);
            }
            if keyword.contains(needle) {
                return Some(1);
            }
            if let Some(score) = fuzzy_match(keyword, needle) {
                let score = score.saturating_add(2);
                best = Some(best.map_or(score, |best: u32| best.min(score)));
            }
        }
        best
    }
}

/// A text kept to its first [`LONGEST_KEYWORD`] bytes, cut between two
/// characters.
fn kept(text: &str) -> &str {
    if text.len() <= LONGEST_KEYWORD {
        return text;
    }
    let mut end = LONGEST_KEYWORD;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// The entries that match a search, best first, those of one score in the
/// order they were handed in; with no search, every entry in its order.
pub fn ranked<'k, T>(
    entries: impl IntoIterator<Item = (T, &'k Keywords)>,
    search: Option<&Search>,
) -> Vec<T> {
    let Some(search) = search else {
        return entries.into_iter().map(|(entry, _)| entry).collect();
    };
    let mut scored: Vec<(u32, T)> = entries
        .into_iter()
        .filter_map(|(entry, keywords)| keywords.score(search).map(|score| (score, entry)))
        .collect();
    scored.sort_by_key(|&(score, _)| score);
    scored.into_iter().map(|(_, entry)| entry).collect()
}
