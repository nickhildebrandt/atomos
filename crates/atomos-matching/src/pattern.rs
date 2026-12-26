// SPDX-License-Identifier: Apache-2.0

//! What a person typed, as it is matched: its terms, each folded, and the
//! match of all of them in a candidate.
//!
//! A pattern's terms are the words of what was typed, parted by white
//! space; a candidate matches when every term does -- each on its own, in
//! any order, as fzf's extended search takes them -- and its score is the
//! sum of the terms' scores. A source matches either
//! [`fuzzy`](Pattern::fuzzy) -- a term's characters in order, anywhere --
//! or [`contained`](Pattern::contained) -- a term as a whole, which a name
//! index finds by a scan of its bytes; both on one scale (`scoring`).
//!
//! Beside its score, a match says its [`MatchKind`]: how closely the text
//! follows what was typed -- each term a word's beginning, a part of a
//! word, or characters spread out. A kind only
//! falls as a person types on ([`Pattern::extends`]): what begins a word
//! for `cal` began one for `ca`. The ranking from use (`usage`) orders
//! by it, so that a result does not jump while a query grows.

use std::cmp::Reverse;
use std::ops::Range;

use crate::folding::folded;
use crate::scoring::{self, Alignment};
use crate::{Candidate, LONGEST_CANDIDATE};

/// The most terms a pattern keeps: those typed after are not matched.
pub const MOST_TERMS: usize = 8;

/// The most characters of a term's folding that are matched: a longer
/// term is matched by its first this many.
pub const LONGEST_TERM: usize = 128;

/// What a person typed, as it is matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    /// The terms, folded, at most [`LONGEST_TERM`] characters each.
    terms: Vec<Vec<char>>,
}

/// A candidate's match of a pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    /// The sum of the terms' scores.
    score: i32,
    /// The first place of the folding any term matched.
    start: usize,
    /// How many characters of the candidate's folding were matched
    /// against.
    length: usize,
    /// The parts of the text the terms matched, in bytes, in order and
    /// merged where they touch.
    ranges: Vec<Range<usize>>,
    /// How closely the text follows the terms: the least close of theirs.
    kind: MatchKind,
}

/// How closely a text follows what was typed, the closer the greater: the
/// least close of the pattern's terms, each the closest of its
/// occurrences in the text's folding.
///
/// Each kind holds of a term whenever it holds of a term the first
/// extends: a word that begins with `cal` begins with `ca`. So a match's
/// kind never rises as a person types on ([`Pattern::extends`]). The start
/// of the text is a word's start like any other, as GIO's search of the
/// installed apps takes the words of a name alike: of matches of one kind,
/// the earlier start ranks first by the [`Rank`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MatchKind {
    /// A term's characters are in the text in order, but not one after
    /// another.
    Subsequence,
    /// Every term is in the text whole, inside a word for some.
    Substring,
    /// Every term is in the text whole at a place that earns a word's
    /// bonus (`Candidate`): the text's start, a word's start, camel case,
    /// or a character that is no part of a word.
    WordPrefix,
}

impl MatchKind {
    /// The word the kind is written with in a file.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Subsequence => "subsequence",
            Self::Substring => "substring",
            Self::WordPrefix => "word-prefix",
        }
    }

    /// The closest kind of `term`'s occurrences in `candidate`, a term
    /// of a pattern -- never empty -- that matched: a subsequence where it
    /// does not occur whole.
    fn of_term(term: &[char], candidate: &Candidate) -> Self {
        let bonuses = candidate.bonuses();
        let mut kind = Self::Subsequence;
        for (start, window) in candidate.folded().windows(term.len()).enumerate() {
            if window != term {
                continue;
            }
            let here = if start == 0 || bonuses[start] > 0 {
                Self::WordPrefix
            } else {
                Self::Substring
            };
            kind = kind.max(here);
        }
        kind
    }
}

/// How a match ranks: the greater is the better -- the higher score, then
/// the earlier start, then the shorter candidate. Matches that rank alike
/// are put in an order of the caller's own, a name or an identifier, so
/// that a list comes out the same every time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Rank {
    score: i32,
    earlier: Reverse<usize>,
    shorter: Reverse<usize>,
}

impl Pattern {
    /// The pattern of what was typed; none where it holds no term -- it is
    /// empty, white space, or marks and default-ignorable code points
    /// alone.
    #[must_use]
    pub fn new(typed: &str) -> Option<Self> {
        let terms: Vec<Vec<char>> = typed
            .split(char::is_whitespace)
            .map(|word| {
                folded(word)
                    .chars()
                    .take(LONGEST_TERM)
                    .collect::<Vec<char>>()
            })
            .filter(|term| !term.is_empty())
            .take(MOST_TERMS)
            .collect();
        (!terms.is_empty()).then_some(Self { terms })
    }

    /// The terms, folded, as a scan of folded text looks for them.
    pub fn terms(&self) -> impl Iterator<Item = String> + '_ {
        self.terms.iter().map(|term| term.iter().collect())
    }

    /// The terms, folded, as characters.
    pub(crate) fn folded_terms(&self) -> &[Vec<char>] {
        &self.terms
    }

    /// Whether this pattern is `earlier` typed on: every term of `earlier`
    /// but its last the same, its last the beginning of this pattern's term
    /// in its place, and perhaps further terms after it -- `ca` typed on
    /// to `cal` or to `ca t`. A pattern extends itself.
    ///
    /// What matches a pattern matches every pattern it extends, and its
    /// [`MatchKind`] there is no less close.
    #[must_use]
    pub fn extends(&self, earlier: &Self) -> bool {
        earlier.terms.split_last().is_some_and(|(last, before)| {
            self.terms.len() >= earlier.terms.len()
                && self.terms[..before.len()] == *before
                && self.terms[before.len()].starts_with(last)
        })
    }

    /// How many characters the folded terms have together.
    pub(crate) fn characters(&self) -> usize {
        self.terms.iter().map(Vec::len).sum()
    }

    /// The match of every term, each fuzzily: its characters in order,
    /// anywhere in the candidate; none where a term does not match.
    #[must_use]
    pub fn fuzzy(&self, candidate: &Candidate) -> Option<Match> {
        self.matched(candidate, scoring::fuzzy)
    }

    /// The match of every term, each contained whole in the candidate;
    /// none where a term is not.
    #[must_use]
    pub fn contained(&self, candidate: &Candidate) -> Option<Match> {
        self.matched(candidate, scoring::contiguous)
    }

    /// How `text` ranks where every term is contained whole in it: what
    /// [`Self::contained`] of its [`Candidate`] ranks, exactly, and none
    /// where it would be none -- without the candidate where the text is
    /// ASCII alone, so that a search over many texts makes one for those it
    /// shows alone.
    #[must_use]
    pub fn contained_rank(&self, text: &str) -> Option<Rank> {
        if !text.is_ascii() || text.len() > LONGEST_CANDIDATE {
            return self
                .contained(&Candidate::new(text))
                .map(|found| found.rank());
        }
        let mut score = 0;
        let mut start = usize::MAX;
        for term in &self.terms {
            let (scored, at) = scoring::contiguous_ascii(term, text.as_bytes())?;
            score += scored;
            start = start.min(at);
        }
        Some(Rank {
            score,
            earlier: Reverse(start),
            shorter: Reverse(text.len()),
        })
    }

    /// Every text of `texts` that all the terms match
    /// [`fuzzy`](Self::fuzzy), by its place in `texts` and with its match:
    /// the best first, and those that rank alike in the order given -- how
    /// a list a person searches by its names orders what is found (an
    /// app's commands, in its window and from the shell's search).
    #[must_use]
    pub fn fuzzy_ranked<'a>(
        &self,
        texts: impl IntoIterator<Item = &'a str>,
    ) -> Vec<(usize, Match)> {
        let mut found: Vec<(usize, Match)> = texts
            .into_iter()
            .enumerate()
            .filter_map(|(index, text)| Some((index, self.fuzzy(&Candidate::new(text))?)))
            .collect();
        // A stable sort: those that rank alike keep the order given.
        found.sort_by_key(|(_, found)| Reverse(found.rank()));
        found
    }

    /// The match of every term by `align`.
    fn matched(
        &self,
        candidate: &Candidate,
        align: fn(&[char], &Candidate) -> Option<Alignment>,
    ) -> Option<Match> {
        let mut score = 0;
        let mut places = Vec::new();
        let mut kind = MatchKind::WordPrefix;
        for term in &self.terms {
            let alignment = align(term, candidate)?;
            score += alignment.score;
            places.extend(alignment.places);
            kind = kind.min(MatchKind::of_term(term, candidate));
        }
        places.sort_unstable();
        places.dedup();
        let start = places.first().copied().unwrap_or(0);
        let mut ranges: Vec<Range<usize>> = Vec::new();
        for place in places {
            let (from, to) = candidate.origin(place);
            match ranges.last_mut() {
                Some(last) if last.end >= from => last.end = last.end.max(to),
                _ => ranges.push(from..to),
            }
        }
        Some(Match {
            score,
            start,
            length: candidate.len(),
            ranges,
            kind,
        })
    }
}

impl Match {
    /// The score: the sum of the terms' scores, the higher the better.
    #[must_use]
    pub const fn score(&self) -> i32 {
        self.score
    }

    /// The parts of the text the terms matched, in bytes of the text the
    /// candidate was made of, in order: what a list highlights.
    #[must_use]
    pub fn ranges(&self) -> &[Range<usize>] {
        &self.ranges
    }

    /// How closely the text follows the terms.
    #[must_use]
    pub const fn kind(&self) -> MatchKind {
        self.kind
    }

    /// How the match ranks among others.
    #[must_use]
    pub const fn rank(&self) -> Rank {
        Rank {
            score: self.score,
            earlier: Reverse(self.start),
            shorter: Reverse(self.length),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{LONGEST_TERM, MOST_TERMS, MatchKind, Pattern};
    use crate::Candidate;

    /// The kind of `typed`'s fuzzy match in `text`.
    fn kind(typed: &str, text: &str) -> Option<MatchKind> {
        Pattern::new(typed)
            .expect("terms")
            .fuzzy(&Candidate::new(text))
            .map(|found| found.kind())
    }

    /// Verifies: R21.8. Technique: partition. Oracle: specification.
    #[test]
    fn a_match_is_of_the_closest_kind_of_its_terms_least_close() {
        // A word's start: the text's, or one after white space, a
        // delimiter, another character that is no part of a word, or by
        // camel case.
        for text in [
            "Calendar",
            "Big Calendar",
            "work/calendar",
            "my_calendar",
            "myCalendar",
        ] {
            assert_eq!(kind("cal", text), Some(MatchKind::WordPrefix), "{text}");
        }
        assert_eq!(kind("CAL cAl", "Calendar"), Some(MatchKind::WordPrefix));
        assert_eq!(kind("end", "Calendar"), Some(MatchKind::Substring));
        assert_eq!(kind("cdr", "Calendar"), Some(MatchKind::Subsequence));
        // The closest of a term's occurrences: `cal` inside `Decal`, and at
        // the start of `Calendar`.
        assert_eq!(kind("cal", "Decal Calendar"), Some(MatchKind::WordPrefix));
        assert_eq!(kind("cal", "Decal"), Some(MatchKind::Substring));
        // The least close of the terms.
        assert_eq!(kind("cal dar", "Calendar"), Some(MatchKind::Substring));
        assert_eq!(kind("cal big", "Big Calendar"), Some(MatchKind::WordPrefix));
        assert_eq!(kind("cal cdr", "Calendar"), Some(MatchKind::Subsequence));
        assert_eq!(kind("caf", "Caf\u{E9}"), Some(MatchKind::WordPrefix));
        // A contained match is never a subsequence.
        let contained = Pattern::new("lend")
            .expect("a term")
            .contained(&Candidate::new("Calendar"))
            .expect("a match");
        assert_eq!(contained.kind(), MatchKind::Substring);
        assert_eq!(MatchKind::WordPrefix.word(), "word-prefix");
        assert_eq!(MatchKind::Substring.word(), "substring");
        assert_eq!(MatchKind::Subsequence.word(), "subsequence");
        assert!(MatchKind::WordPrefix > MatchKind::Substring);
        assert!(MatchKind::Substring > MatchKind::Subsequence);
    }

    /// Verifies: R21.8. Technique: partition. Oracle: specification.
    #[test]
    fn a_pattern_extends_what_was_typed_before_it_and_itself() {
        let extends = |later: &str, earlier: &str| {
            Pattern::new(later)
                .expect("terms")
                .extends(&Pattern::new(earlier).expect("terms"))
        };
        assert!(extends("cal", "ca"));
        assert!(extends("ca", "ca"));
        assert!(extends("ca ", "ca"));
        assert!(extends("ca t", "ca"));
        assert!(extends("ca te", "ca t"));
        assert!(extends("CA", "ca"));
        assert!(!extends("ca", "cal"));
        assert!(!extends("cb", "ca"));
        assert!(!extends("ca x", "ca t"));
        assert!(!extends("cal t", "ca t"));
        assert!(!extends("ca", "ca t"));
    }

    #[test]
    fn a_pattern_is_its_words_folded_and_none_without_one() {
        let pattern = Pattern::new("  Stra\u{DF}e  K\u{F6}ln ").expect("terms");
        assert_eq!(pattern.terms().collect::<Vec<_>>(), ["strasse", "koln"]);
        assert_eq!(Pattern::new(""), None);
        assert_eq!(Pattern::new(" \t\u{A0}"), None);
        assert_eq!(Pattern::new("\u{301}"), None);
        assert_eq!(Pattern::new("\u{AD} \u{200B}\u{FE0F}"), None);
        let many = (0..20)
            .map(|word| format!("w{word}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(
            Pattern::new(&many).expect("terms").terms().count(),
            MOST_TERMS
        );
        let long = "x".repeat(LONGEST_TERM * 2);
        assert_eq!(
            Pattern::new(&long)
                .expect("a term")
                .terms()
                .next()
                .map(|term| term.len()),
            Some(LONGEST_TERM)
        );
    }

    /// The cases the first property below draws since its classes are
    /// Unicode's, pinned: the typed text's terms lie apart at an
    /// ideographic space as at a space, and a text's words at a no-break
    /// space; the contained match is a fuzzy one too, scoring no higher.
    /// Technique: equivalence partition (ASCII's white space and Unicode's).
    /// Oracle: specification -- a pattern is its words; a contained match
    /// is a fuzzy one.
    #[test]
    fn terms_lie_apart_at_unicode_s_white_space_as_at_a_space() {
        let pattern = Pattern::new("doc\u{3000}rep").expect("terms");
        assert_eq!(pattern.terms().collect::<Vec<_>>(), ["doc", "rep"]);
        let candidate = Candidate::new("Documents\u{a0}Report");
        let contained = pattern.contained(&candidate).expect("a match");
        assert_eq!(contained.ranges(), [0..3, 11..14]);
        let fuzzy = pattern.fuzzy(&candidate).expect("a match");
        assert!(fuzzy.score() >= contained.score());
    }

    #[test]
    fn every_term_must_match_and_the_scores_add_up() {
        let pattern = Pattern::new("doc rep").expect("terms");
        let candidate = Candidate::new("Documents/Report.odt");
        let both = pattern.fuzzy(&candidate).expect("a match");
        let doc = Pattern::new("doc")
            .expect("a term")
            .fuzzy(&candidate)
            .expect("a match");
        let rep = Pattern::new("rep")
            .expect("a term")
            .fuzzy(&candidate)
            .expect("a match");
        assert_eq!(both.score(), doc.score() + rep.score());
        assert_eq!(both.ranges(), [0..3, 10..13]);
        assert_eq!(
            Pattern::new("doc zzz").expect("terms").fuzzy(&candidate),
            None
        );
        assert_eq!(
            Pattern::new("doc zzz")
                .expect("terms")
                .contained(&candidate),
            None
        );
        assert_eq!(
            pattern.contained(&candidate).expect("a match").ranges(),
            [0..3, 10..13]
        );
    }

    #[test]
    fn a_match_highlights_the_text_as_it_was_written() {
        // `\u{DF}` matched by `ss`: the two bytes of the one character.
        let found = Pattern::new("strasse")
            .expect("a term")
            .contained(&Candidate::new("Gro\u{DF}e Stra\u{DF}e"))
            .expect("a match");
        assert_eq!(found.ranges(), std::slice::from_ref(&(7..14)));
        // A word typed across a soft hyphen, or with one: the written
        // word whole but its soft hyphen, which no term matched.
        let hyphenated = Candidate::new("Bild\u{AD}schirm");
        for typed in ["bildschirm", "Bild\u{AD}schirm"] {
            let found = Pattern::new(typed)
                .expect("a term")
                .contained(&hyphenated)
                .expect("a match");
            assert_eq!(found.ranges(), [0..4, 6..12]);
        }
        // Terms that overlap highlight once.
        let overlapping = Pattern::new("ab bc")
            .expect("terms")
            .contained(&Candidate::new("abc"))
            .expect("a match");
        assert_eq!(overlapping.ranges(), std::slice::from_ref(&(0..3)));
    }

    #[test]
    fn of_equal_scores_the_earlier_start_then_the_shorter_text_ranks_first() {
        let pattern = Pattern::new("lon").expect("a term");
        let london = pattern
            .contained(&Candidate::new("London"))
            .expect("a match");
        let longer = pattern
            .contained(&Candidate::new("Londonderry"))
            .expect("a match");
        let east = pattern
            .contained(&Candidate::new("East London"))
            .expect("a match");
        let barcelona = pattern
            .contained(&Candidate::new("Barcelona"))
            .expect("a match");
        assert_eq!(london.score(), longer.score());
        assert!(london.rank() > longer.rank());
        assert!(longer.rank() > east.rank());
        assert!(east.rank() > barcelona.rank());
    }

    /// Verifies: R7.5, R21.6. Technique: equivalence partition (a better
    /// match, alike matches, no match). Oracle: specification -- the best
    /// first, alike ones in the order given, none that does not match.
    #[test]
    fn a_list_is_ranked_best_first_and_alike_texts_keep_their_order() {
        let texts = ["Show Preferences", "Print", "Paste", "Undo", "Print"];
        let found = Pattern::new("p")
            .expect("a term")
            .fuzzy_ranked(texts.iter().copied());
        let order: Vec<usize> = found.iter().map(|(index, _)| *index).collect();
        assert_eq!(order, [1, 2, 4, 0]);
        let print = Pattern::new("prnt")
            .expect("a term")
            .fuzzy_ranked(texts.iter().copied());
        let places: Vec<(usize, Vec<std::ops::Range<usize>>)> = print
            .into_iter()
            .map(|(index, found)| (index, found.ranges().to_vec()))
            .collect();
        assert_eq!(places, [(1, vec![0..2, 3..5]), (4, vec![0..2, 3..5])]);
        assert_eq!(
            Pattern::new("zzz")
                .expect("a term")
                .fuzzy_ranked(texts.iter().copied()),
            []
        );
    }

    #[test]
    fn a_text_longer_than_a_candidate_ranks_by_what_a_candidate_holds() {
        let pattern = Pattern::new("abc").expect("a term");
        let long = format!("{}abc", "x".repeat(crate::LONGEST_CANDIDATE));
        assert_eq!(pattern.contained_rank(&long), None);
        let early = format!("abc{}", "x".repeat(crate::LONGEST_CANDIDATE));
        assert_eq!(
            pattern.contained_rank(&early),
            pattern
                .contained(&Candidate::new(&early))
                .map(|found| found.rank())
        );
        assert!(pattern.contained_rank(&early).is_some());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_contained_match_is_a_fuzzy_one_and_scores_no_higher(
            // Terms apart at Unicode's white space as at a space.
            typed in "[a-c \u{3000}]{1,6}",
            text in "[a-cA-C _\u{a0}\u{3000}]{0,12}",
        ) {
            let Some(pattern) = Pattern::new(&typed) else { return Ok(()) };
            let candidate = Candidate::new(&text);
            if let Some(contained) = pattern.contained(&candidate) {
                let fuzzy = pattern.fuzzy(&candidate).expect("a contained match is fuzzy too");
                assert!(fuzzy.score() >= contained.score());
            }
        }

        #[test]
        fn the_rank_of_an_ascii_text_is_its_candidate_s_exactly(
            typed in "[a-cA-C1 _.]{1,6}|[a-c\u{e9}\u{df} ]{1,4}",
            text in "[a-cA-C1 _./]{0,16}|[a-c\u{c9}\u{df} ]{0,8}",
        ) {
            let Some(pattern) = Pattern::new(&typed) else { return Ok(()) };
            let general = pattern.contained(&Candidate::new(&text)).map(|found| found.rank());
            assert_eq!(pattern.contained_rank(&text), general);
        }

        /// Verifies: R21.8. Technique: property. Oracle: invariant.
        #[test]
        fn what_matches_a_text_typed_on_matches_the_text_before_and_no_less_closely(
            typed in "[a-cA-C]{1,3}( [a-c]{1,2})?",
            more in "[a-c ]{0,3}",
            text in "[a-cA-C _/]{0,14}",
        ) {
            let before = Pattern::new(&typed).expect("terms");
            let after = Pattern::new(&format!("{typed}{more}")).expect("terms");
            assert!(after.extends(&before));
            let candidate = Candidate::new(&text);
            for (later, earlier) in [
                (after.fuzzy(&candidate), before.fuzzy(&candidate)),
                (after.contained(&candidate), before.contained(&candidate)),
            ] {
                if let Some(later) = later {
                    let earlier = earlier.expect("the text before matches");
                    assert!(earlier.kind() >= later.kind());
                }
            }
        }

        /// Verifies: R7.5, R21.6. Technique: property, any words and any
        /// list. Oracle: invariant -- what is found is what matches, each
        /// once, ranked from the best, alike ones in the order given.
        #[test]
        fn a_ranked_list_holds_every_match_once_in_rank_then_given_order(
            typed in "[a-c ]{1,4}",
            texts in proptest::collection::vec("[a-cA-C _]{0,8}", 0..12),
        ) {
            let Some(pattern) = Pattern::new(&typed) else { return Ok(()) };
            let found = pattern.fuzzy_ranked(texts.iter().map(String::as_str));
            let matching: Vec<usize> = (0..texts.len())
                .filter(|index| pattern.fuzzy(&Candidate::new(&texts[*index])).is_some())
                .collect();
            let mut indices: Vec<usize> = found.iter().map(|(index, _)| *index).collect();
            for pair in found.windows(2) {
                let ((first, one), (second, other)) = (&pair[0], &pair[1]);
                assert!(one.rank() > other.rank() || (one.rank() == other.rank() && first < second));
            }
            for (index, found) in &found {
                assert_eq!(Some(found), pattern.fuzzy(&Candidate::new(&texts[*index])).as_ref());
            }
            indices.sort_unstable();
            assert_eq!(indices, matching);
        }

        #[test]
        fn any_typed_text_matches_any_text_without_a_panic(typed in any::<String>(), text in any::<String>()) {
            if let Some(pattern) = Pattern::new(&typed) {
                let candidate = Candidate::new(&text);
                for found in [pattern.fuzzy(&candidate), pattern.contained(&candidate)].into_iter().flatten() {
                    for range in found.ranges() {
                        assert!(text.is_char_boundary(range.start) && text.is_char_boundary(range.end));
                    }
                }
            }
        }
    }
}
