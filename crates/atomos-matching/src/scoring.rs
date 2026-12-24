// SPDX-License-Identifier: Apache-2.0

//! The score of a term's match in a candidate, and the alignment that
//! earns it: fuzzy -- the term's characters in order, anywhere -- or
//! contiguous -- the term as a whole.
//!
//! An alignment of a term of `m` characters is the places `p1 < ... < pm`
//! of the candidate's folding that hold them. Its score is fzf's, in the
//! shape of its version 2 (Smith and Waterman's local alignment, with
//! Gotoh's affine gaps):
//!
//! - each character matched earns [`MATCH`] and the bonus of its place
//!   ([`Candidate`]'s);
//! - the first earns its bonus [`FIRST_MULTIPLIER`] times;
//! - a character right after the one before it earns the larger of its
//!   bonus and [`CONSECUTIVE`];
//! - a gap of `g` characters between two matched ones costs
//!   [`GAP_START`] and `g - 1` times [`GAP_EXTENSION`];
//! - what comes before the first and after the last costs nothing.
//!
//! fzf lets a run of consecutive characters inherit the bonus of the run's
//! first, which makes the score of an alignment depend on more than its
//! neighbours and its version 2 only approximately the best; here a
//! character of a run earns at least [`CONSECUTIVE`], so that [`fuzzy`] is
//! exactly the best alignment's score -- held to every alignment of small
//! texts by a property test. Of alignments that score the same, the one
//! that starts first is taken, then the one that runs consecutively.
//!
//! A contiguous match ([`contiguous`]) is scored by the same rule, over
//! the alignments that are one run: the scores of both kinds are on one
//! scale, and a source that asks for contained terms ranks beside one
//! that asks for fuzzy ones.

use crate::Candidate;
use crate::candidate::ascii_bonus;

/// What each character matched earns.
pub(crate) const MATCH: i32 = 16;
/// What a gap costs for its first character.
pub(crate) const GAP_START: i32 = 3;
/// What a gap costs for each further character.
pub(crate) const GAP_EXTENSION: i32 = 1;
/// What a character matched right after the one before earns at least.
pub(crate) const CONSECUTIVE: i32 = 4;
/// How many times the first character matched earns its bonus.
pub(crate) const FIRST_MULTIPLIER: i32 = 2;

/// No alignment: lower than any score.
const NONE: i32 = i32::MIN / 4;

/// An alignment: its score, and the places of the folding it matched, in
/// order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Alignment {
    /// The score.
    pub(crate) score: i32,
    /// The places matched, the first of them its start.
    pub(crate) places: Vec<usize>,
}

/// A score and where its alignment started, compared so that the greater
/// is the better: the higher score, then the earlier start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cell {
    score: i32,
    start: usize,
}

impl Cell {
    /// No alignment.
    const NONE: Self = Self {
        score: NONE,
        start: usize::MAX,
    };

    /// Whether this is an alignment at all.
    const fn exists(self) -> bool {
        self.score > NONE
    }

    /// This cell's alignment with `added` to its score.
    const fn plus(self, added: i32) -> Self {
        Self {
            score: self.score + added,
            start: self.start,
        }
    }

    /// Whether this is better than `other`: a higher score, or the same
    /// and an earlier start.
    const fn beats(self, other: Self) -> bool {
        self.score > other.score || (self.score == other.score && self.start < other.start)
    }
}

/// The best fuzzy alignment of `term` in `candidate`: none where its
/// characters are not all there in order, or the term is empty.
pub(crate) fn fuzzy(term: &[char], candidate: &Candidate) -> Option<Alignment> {
    let text = candidate.folded();
    let bonuses = candidate.bonuses();
    let (m, n) = (term.len(), text.len());
    if m == 0 || m > n || !subsequence(term, text) {
        return None;
    }
    // `matched[i * n + j]`: the best alignment of the term's first `i + 1`
    // characters whose last is at `j`; `gapped[i * n + j]`: the best whose
    // `i + 1`-th is before `j`, the characters after it up to `j` skipped.
    let mut matched = vec![Cell::NONE; m * n];
    let mut gapped = vec![Cell::NONE; m * n];
    // Whether `matched` came from the character before (else from a gap),
    // and whether `gapped` opened its gap there (else extended one).
    let mut consecutive = vec![false; m * n];
    let mut opened = vec![false; m * n];
    for (i, &wanted) in term.iter().enumerate() {
        for j in 0..n {
            let at = i * n + j;
            if text[j] == wanted {
                if i == 0 {
                    matched[at] = Cell {
                        score: MATCH + FIRST_MULTIPLIER * bonuses[j],
                        start: j,
                    };
                } else if j > 0 {
                    let before = (i - 1) * n + (j - 1);
                    let run = if matched[before].exists() {
                        matched[before].plus(MATCH + bonuses[j].max(CONSECUTIVE))
                    } else {
                        Cell::NONE
                    };
                    let gap = if gapped[before].exists() {
                        gapped[before].plus(MATCH + bonuses[j])
                    } else {
                        Cell::NONE
                    };
                    if gap.beats(run) {
                        matched[at] = gap;
                    } else {
                        matched[at] = run;
                        consecutive[at] = run.exists();
                    }
                }
            }
            if j > 0 {
                let left = at - 1;
                let open = if matched[left].exists() {
                    matched[left].plus(-GAP_START)
                } else {
                    Cell::NONE
                };
                let extend = if gapped[left].exists() {
                    gapped[left].plus(-GAP_EXTENSION)
                } else {
                    Cell::NONE
                };
                if extend.beats(open) {
                    gapped[at] = extend;
                } else {
                    gapped[at] = open;
                    opened[at] = open.exists();
                }
            }
        }
    }
    let last = (m - 1) * n;
    let mut best = None;
    for j in 0..n {
        let cell = matched[last + j];
        if cell.exists() && best.is_none_or(|(_, kept): (usize, Cell)| cell.beats(kept)) {
            best = Some((j, cell));
        }
    }
    let (end, cell) = best?;
    // Back along the choices made, from the last character matched.
    let mut places = vec![0; m];
    let (mut i, mut j) = (m - 1, end);
    loop {
        places[i] = j;
        if i == 0 {
            break;
        }
        if consecutive[i * n + j] {
            i -= 1;
            j -= 1;
            continue;
        }
        // From a gap: walk left over the skipped characters to where the
        // character before was matched.
        i -= 1;
        j -= 1;
        while !opened[i * n + j] {
            j -= 1;
        }
        j -= 1;
    }
    Some(Alignment {
        score: cell.score,
        places,
    })
}

/// The best contiguous alignment of `term` in `candidate`: the term's
/// occurrence that scores highest, the first of those that score the same;
/// none where it does not occur, or is empty.
pub(crate) fn contiguous(term: &[char], candidate: &Candidate) -> Option<Alignment> {
    let text = candidate.folded();
    let bonuses = candidate.bonuses();
    let m = term.len();
    if m == 0 || m > text.len() {
        return None;
    }
    let mut best: Option<(i32, usize)> = None;
    for start in 0..=text.len() - m {
        if text[start..start + m] != *term {
            continue;
        }
        let score = run_score(bonuses[start..start + m].iter().copied());
        if best.is_none_or(|(kept, _)| score > kept) {
            best = Some((score, start));
        }
    }
    let (score, start) = best?;
    Some(Alignment {
        score,
        places: (start..start + m).collect(),
    })
}

/// [`contiguous`]'s score and start for a text of ASCII alone, `text`,
/// read as it is: its folding is its lower case, and each character's
/// bonus is taken where it is met, so that nothing is made for it.
pub(crate) fn contiguous_ascii(term: &[char], text: &[u8]) -> Option<(i32, usize)> {
    let m = term.len();
    if m == 0 || m > text.len() {
        return None;
    }
    let mut best: Option<(i32, usize)> = None;
    for start in 0..=text.len() - m {
        let occurs = text[start..start + m]
            .iter()
            .zip(term)
            .all(|(&byte, &wanted)| char::from(byte.to_ascii_lowercase()) == wanted);
        if !occurs {
            continue;
        }
        let score = run_score((start..start + m).map(|index| {
            ascii_bonus(text[index], index.checked_sub(1).map(|before| text[before]))
        }));
        if best.is_none_or(|(kept, _)| score > kept) {
            best = Some((score, start));
        }
    }
    best
}

/// The score of a run of characters matched one after another, by their
/// bonuses.
fn run_score(bonuses: impl IntoIterator<Item = i32>) -> i32 {
    let mut score = 0;
    for (index, bonus) in bonuses.into_iter().enumerate() {
        score += MATCH
            + if index == 0 {
                FIRST_MULTIPLIER * bonus
            } else {
                bonus.max(CONSECUTIVE)
            };
    }
    score
}

/// Whether `term`'s characters are all in `text`, in order.
fn subsequence(term: &[char], text: &[char]) -> bool {
    let mut rest = text.iter();
    term.iter()
        .all(|wanted| rest.any(|character| character == wanted))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop, proptest};

    use super::{
        CONSECUTIVE, FIRST_MULTIPLIER, GAP_EXTENSION, GAP_START, MATCH, contiguous,
        contiguous_ascii, fuzzy,
    };
    use crate::Candidate;
    use crate::candidate::{BOUNDARY, BOUNDARY_WHITE};

    /// The score of the alignment at `places`, by the rule as the module
    /// states it, computed apart from the scorer.
    fn scored(candidate: &Candidate, places: &[usize]) -> i32 {
        let bonuses = candidate.bonuses();
        let mut score = 0;
        for (index, &place) in places.iter().enumerate() {
            score += MATCH;
            if index == 0 {
                score += FIRST_MULTIPLIER * bonuses[place];
                continue;
            }
            let before = places[index - 1];
            if place == before + 1 {
                score += bonuses[place].max(CONSECUTIVE);
            } else {
                let gap = i32::try_from(place - before - 1).expect("small");
                score += bonuses[place] - GAP_START - (gap - 1) * GAP_EXTENSION;
            }
        }
        score
    }

    /// Every alignment of `term` in `candidate`: each increasing choice of
    /// places that hold its characters.
    fn alignments(
        term: &[char],
        text: &[char],
        from: usize,
        chosen: &mut Vec<usize>,
        all: &mut Vec<Vec<usize>>,
    ) {
        if chosen.len() == term.len() {
            all.push(chosen.clone());
            return;
        }
        for place in from..text.len() {
            if text[place] == term[chosen.len()] {
                chosen.push(place);
                alignments(term, text, place + 1, chosen, all);
                chosen.pop();
            }
        }
    }

    /// The best of every alignment: its score, then the earliest start.
    fn best_of_all(
        term: &[char],
        candidate: &Candidate,
        contiguous_only: bool,
    ) -> Option<(i32, usize)> {
        let mut all = Vec::new();
        alignments(term, candidate.folded(), 0, &mut Vec::new(), &mut all);
        all.into_iter()
            .filter(|places| {
                !contiguous_only || places.windows(2).all(|pair| pair[1] == pair[0] + 1)
            })
            .map(|places| (scored(candidate, &places), places[0]))
            .max_by(|one, other| one.0.cmp(&other.0).then(other.1.cmp(&one.1)))
    }

    #[test]
    fn a_word_s_start_outscores_its_inside_and_a_run_outscores_a_scatter() {
        let term: Vec<char> = "lon".chars().collect();
        let london = fuzzy(&term, &Candidate::new("London")).expect("a match");
        let east = fuzzy(&term, &Candidate::new("East London")).expect("a match");
        let barcelona = fuzzy(&term, &Candidate::new("Barcelona")).expect("a match");
        let scattered = fuzzy(&term, &Candidate::new("xlyon")).expect("a match");
        assert_eq!(london.score, east.score);
        assert_eq!(london.places, [0, 1, 2]);
        assert_eq!(east.places, [5, 6, 7]);
        assert!(london.score > barcelona.score);
        assert!(barcelona.score > scattered.score);
        assert_eq!(
            london.score,
            3 * MATCH + FIRST_MULTIPLIER * BOUNDARY_WHITE + 2 * CONSECUTIVE
        );
        // At a word's start inside a name: after `_`.
        let boundary = fuzzy(&term, &Candidate::new("x_lon")).expect("a match");
        assert_eq!(
            boundary.score,
            3 * MATCH + FIRST_MULTIPLIER * BOUNDARY + 2 * CONSECUTIVE
        );
        assert_eq!(fuzzy(&term, &Candidate::new("lo")), None);
        assert_eq!(fuzzy(&term, &Candidate::new("nol")), None);
        assert_eq!(fuzzy(&[], &Candidate::new("lon")), None);
    }

    #[test]
    fn a_contained_term_is_its_best_occurrence_and_a_scattered_one_is_none() {
        let term: Vec<char> = "ab".chars().collect();
        let found = contiguous(&term, &Candidate::new("cab ab")).expect("a match");
        // The occurrence at a word's start beats the one inside a word.
        assert_eq!(found.places, [4, 5]);
        assert_eq!(contiguous(&term, &Candidate::new("a_b")), None);
        assert_eq!(contiguous(&term, &Candidate::new("a")), None);
        assert_eq!(contiguous(&[], &Candidate::new("ab")), None);
        // Of equal occurrences, the first.
        let first = contiguous(&term, &Candidate::new("ab ab")).expect("a match");
        assert_eq!(first.places, [0, 1]);
        // The ASCII path says the same, without a candidate.
        for text in ["cab ab", "a_b", "a", "ab ab", "CAB Ab"] {
            let general = contiguous(&term, &Candidate::new(text))
                .map(|found| (found.score, found.places[0]));
            assert_eq!(contiguous_ascii(&term, text.as_bytes()), general, "{text}");
        }
        assert_eq!(contiguous_ascii(&[], b"ab"), None);
    }

    /// The cases the first two properties below draw since their classes
    /// reach beyond ASCII, pinned: a letter that folds to two, a ligature,
    /// a title case, a letter without case, an Arabic three and an
    /// ideographic space each score as the best of every alignment and of
    /// every run, and the places index the folded text. Technique:
    /// equivalence partition (one case of each class). Oracle: the
    /// properties' own, every alignment tried.
    #[test]
    fn the_classes_beyond_ascii_score_as_the_best_of_every_alignment() {
        for (text, term) in [
            ("\u{df}a", "sa"),
            ("\u{fb01}b", "ib"),
            ("\u{1c5}a", "a"),
            ("\u{3072}1\u{663}", "1"),
            ("a\u{3000}b", "ab"),
        ] {
            let candidate = Candidate::new(text);
            let term: Vec<char> = term.chars().collect();
            let best =
                |found: Option<super::Alignment>| found.map(|found| (found.score, found.places[0]));
            assert_eq!(
                best(fuzzy(&term, &candidate)),
                best_of_all(&term, &candidate, false),
                "{text}"
            );
            assert_eq!(
                best(contiguous(&term, &candidate)),
                best_of_all(&term, &candidate, true),
                "{text}"
            );
        }
        // "\u{df}" folds to two: the run of "sa" begins at its second.
        let found = contiguous(&['s', 'a'], &Candidate::new("\u{df}a")).expect("a run");
        assert_eq!(found.places, [1, 2]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_fuzzy_score_is_the_best_of_every_alignment(
            // A character of every class beyond ASCII's too -- a letter
            // without case, a title case, a number, Unicode's white space
            // -- and two that fold to two: the places index the folding.
            text in "[abAB _/1\u{3072}\u{1c5}\u{663}\u{3000}\u{df}\u{fb01}]{0,9}",
            term in "[ab1s]{1,4}",
        ) {
            let candidate = Candidate::new(&text);
            let term: Vec<char> = term.chars().collect();
            let expected = best_of_all(&term, &candidate, false);
            let found = fuzzy(&term, &candidate);
            assert_eq!(found.as_ref().map(|found| (found.score, found.places[0])), expected);
            if let Some(found) = found {
                // The places it gives are an alignment, and earn its score.
                assert_eq!(scored(&candidate, &found.places), found.score);
                for (index, &place) in found.places.iter().enumerate() {
                    assert_eq!(candidate.folded()[place], term[index]);
                }
            }
        }

        #[test]
        fn the_contiguous_score_is_the_best_of_every_run_and_never_beats_the_fuzzy(
            // Every class, as above.
            text in "[abAB _/1\u{3072}\u{1c5}\u{663}\u{3000}\u{df}\u{fb01}]{0,9}",
            term in "[ab1s]{1,3}",
        ) {
            let candidate = Candidate::new(&text);
            let term: Vec<char> = term.chars().collect();
            let expected = best_of_all(&term, &candidate, true);
            let found = contiguous(&term, &candidate);
            assert_eq!(found.as_ref().map(|found| (found.score, found.places[0])), expected);
            if let Some(found) = found {
                let fuzzy = fuzzy(&term, &candidate).expect("a run is an alignment");
                assert!(fuzzy.score >= found.score);
            }
        }

        #[test]
        fn any_text_and_term_are_scored_without_a_panic(
            text in prop::collection::vec(prop::char::any(), 0..64),
            term in prop::collection::vec(prop::char::any(), 0..8),
        ) {
            let text: String = text.into_iter().collect();
            let candidate = Candidate::new(&text);
            let _ = fuzzy(&term, &candidate);
            let _ = contiguous(&term, &candidate);
        }
    }
}
