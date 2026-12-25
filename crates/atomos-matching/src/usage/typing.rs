// SPDX-License-Identifier: Apache-2.0

//! A search as a person types it, keystroke by keystroke: the results of
//! each text ordered by their [`Relevance`], and what was shown kept where
//! it deserves to be.
//!
//! The rule, in its order:
//!
//! 1. Results are ordered by their relevance, the greater first; of equal
//!    ones, the caller's order stands.
//! 2. For the same text again -- results that came later, a source that
//!    answered after the others -- every result shown keeps its place, in
//!    the order it was shown in, and a result not shown before comes below
//!    them: a later source only adds below what is shown.
//! 3. For the text typed on ([`Pattern::extends`]), the result on top --
//!    what Enter opens -- stays on top while it still matches at least as
//!    closely ([`MatchKind`]), unless the new first has a latch made for a
//!    text longer than the one it was shown for, and longer than the
//!    top's own: one the person made for what they type now.
//! 4. Otherwise -- a character taken away, another text -- the order of 1
//!    stands.
//!
//! Without the rule, a result could pass the top while it keeps its kind
//! only by its score, between results of the same latch, kind and frecency
//! (`Relevance`), or by a latch the person made for the longer text; with
//! it, only by the latter. Below the top, the text typed on orders afresh:
//! the person's further characters say more of what they look for.

use std::cmp::Reverse;
use std::collections::BTreeMap;

use crate::usage::{Item, Relevance};
use crate::{MatchKind, Pattern};

/// A result of a search, ranked: the item it is, how it ranks, and what the
/// caller shows of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ranked<T> {
    /// The item it is.
    pub item: Item,
    /// How it ranks for the person.
    pub relevance: Relevance,
    /// What the caller shows of it.
    pub result: T,
}

/// A search as a person types it: what was shown, for which text. One for
/// each section of a search, each time its field is opened, every result
/// of the section for one text handed in one call -- of the overview's
/// search, the shell's own sources ranked together, and each provider's
/// section its own (decision 0262): a source that answers later then only
/// adds to its own section, and each section's top stays while typed, in
/// whatever order the sections answer.
#[derive(Debug, Clone, Default)]
pub struct Typing {
    /// What was shown last, where anything was.
    shown: Option<Shown>,
}

/// The results shown, for the text they were shown for.
#[derive(Debug, Clone)]
struct Shown {
    /// The text, as matched.
    pattern: Pattern,
    /// The results' items, in the order shown, each with how closely it
    /// matched the text.
    order: Vec<(Item, MatchKind)>,
}

impl Typing {
    /// A search not yet typed into.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `results`, the results of what the person typed now, `pattern`,
    /// put in the order they are shown in (the module's rule), which is
    /// what was shown from now on.
    pub fn order<T>(&mut self, pattern: &Pattern, results: &mut [Ranked<T>]) {
        results.sort_by_key(|ranked| Reverse(ranked.relevance));
        if let Some(shown) = &self.shown {
            if *pattern == shown.pattern {
                let places: BTreeMap<&Item, usize> = shown
                    .order
                    .iter()
                    .enumerate()
                    .map(|(place, (item, _))| (item, place))
                    .collect();
                results.sort_by_key(|ranked| {
                    places.get(&ranked.item).map_or((1, 0), |&place| (0, place))
                });
            } else if pattern.extends(&shown.pattern)
                && let Some((top, kind)) = shown.order.first()
                && let Some(kept) = results
                    .iter()
                    .position(|ranked| ranked.item == *top && ranked.relevance.kind() >= *kind)
            {
                let first = results[0].relevance.latch();
                let latched =
                    first > shown.pattern.characters() && first > results[kept].relevance.latch();
                if !latched {
                    results[..=kept].rotate_right(1);
                }
            }
        }
        self.shown = Some(Shown {
            pattern: pattern.clone(),
            order: results
                .iter()
                .map(|ranked| (ranked.item.clone(), ranked.relevance.kind()))
                .collect(),
        });
    }

    /// The item shown on top: what Enter opens.
    #[must_use]
    pub fn top(&self) -> Option<&Item> {
        self.shown
            .as_ref()
            .and_then(|shown| shown.order.first())
            .map(|(item, _)| item)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop, proptest};

    use super::{Ranked, Typing};
    use crate::usage::tests::shown_as;
    use crate::usage::{HALF_LIFE, Item, Usage};
    use crate::{Candidate, MatchKind, Pattern};

    /// A moment of 2026, seconds since the Unix epoch.
    const NOW: i64 = 1_798_000_000;

    /// The results of `typed` among `names`, ranked by `usage` and ordered
    /// by `typing`, as names.
    fn shown(
        usage: &Usage,
        typing: &mut Typing,
        names: &[&'static str],
        typed: &str,
    ) -> Vec<&'static str> {
        let pattern = Pattern::new(typed).expect("a term");
        let ranking = usage.ranking(&pattern, NOW);
        let mut results: Vec<Ranked<&'static str>> = names
            .iter()
            .filter_map(|&name| {
                let found = pattern.fuzzy(&Candidate::new(name))?;
                let item: Item = name.parse().expect("an identifier");
                let relevance = ranking.relevance(&item, &found);
                Some(Ranked {
                    item,
                    relevance,
                    result: name,
                })
            })
            .collect();
        typing.order(&pattern, &mut results);
        results.into_iter().map(|ranked| ranked.result).collect()
    }

    /// The item `name` names.
    fn item(name: &str) -> Item {
        name.parse().expect("an identifier")
    }

    /// Verifies: R21.8. Technique: state-transition. Oracle: specification.
    #[test]
    fn the_top_goes_when_it_no_longer_matches_and_another_text_is_ordered_afresh() {
        // Never used, all three begin with `te`: the shortest first.
        let usage = Usage::new();
        let names = ["Text Editor", "Terminal", "Tetris Extra"];
        let mut typing = Typing::new();
        assert_eq!(shown(&usage, &mut typing, &names, "te")[0], "Terminal");
        assert_eq!(typing.top(), Some(&item("Terminal")));
        // Typed on to `te x`: the Terminal no longer matches; of the two
        // that hold an `x` inside a word, the shorter first.
        assert_eq!(
            shown(&usage, &mut typing, &names, "te x"),
            ["Text Editor", "Tetris Extra"]
        );
        // `te ex` is no text typed on from `te x`: ordered afresh, the
        // Tetris, whose word `Extra` begins with `ex`, before the Text
        // Editor, which holds `ex` inside `Text`.
        assert_eq!(
            shown(&usage, &mut typing, &names, "te ex"),
            ["Tetris Extra", "Text Editor"]
        );
        // A character taken away: ordered afresh too.
        assert_eq!(
            shown(&usage, &mut typing, &names, "te"),
            ["Terminal", "Text Editor", "Tetris Extra"]
        );
        // No result: nothing on top.
        assert_eq!(shown(&usage, &mut typing, &names, "q"), Vec::<&str>::new());
        assert_eq!(typing.top(), None);
        assert_eq!(Typing::new().top(), None);
    }

    /// Verifies: R21.8. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_top_of_equal_kind_is_kept_against_a_better_score_and_yields_to_a_longer_latch() {
        // `ab` begins both, the shorter first; typed on to `abc`, the
        // other's `C` begins a word by camel case and scores more: ordered
        // afresh it would come first, and the top would jump.
        let names = ["abc_lo", "abCdefg"];
        let usage = Usage::new();
        assert_eq!(
            shown(&usage, &mut Typing::new(), &names, "abc"),
            ["abCdefg", "abc_lo"]
        );
        let mut typing = Typing::new();
        assert_eq!(shown(&usage, &mut typing, &names, "ab")[0], "abc_lo");
        assert_eq!(
            shown(&usage, &mut typing, &names, "abc"),
            ["abc_lo", "abCdefg"]
        );
        // A latch made for the longer text takes the top.
        let mut usage = Usage::new();
        let pattern = Pattern::new("abc").expect("a term");
        let as_shown = shown_as(&usage, &pattern, &item("abCdefg"), "abCdefg", NOW);
        usage.chosen(&pattern, &item("abCdefg"), &as_shown, NOW);
        let mut typing = Typing::new();
        // `ab`: the latch of `abc` binds no shorter text; the use counts.
        assert_eq!(shown(&usage, &mut typing, &names, "ab")[0], "abCdefg");
        let mut typing = Typing::new();
        assert_eq!(shown(&Usage::new(), &mut typing, &names, "ab")[0], "abc_lo");
        assert_eq!(shown(&usage, &mut typing, &names, "abc")[0], "abCdefg");
    }

    /// Verifies: R21.8. Technique: state-transition. Oracle: specification.
    #[test]
    fn for_the_same_text_what_was_shown_keeps_its_place_and_a_later_result_comes_below() {
        let mut usage = Usage::new();
        let mut typing = Typing::new();
        // The apps answered first: the Clocks before the Calendar.
        assert_eq!(
            shown(&usage, &mut typing, &["Clocks", "Calendar"], "c"),
            ["Clocks", "Calendar"]
        );
        // Then a later source's result, much used and latched to `c`, and
        // the Calendar used since: what was shown keeps its order, and the
        // newcomer comes below it.
        let pattern = Pattern::new("c").expect("a term");
        let as_shown = shown_as(&usage, &pattern, &item("Contacts"), "Contacts", NOW);
        usage.chosen(&pattern, &item("Contacts"), &as_shown, NOW);
        usage.used(&item("Contacts"), NOW + HALF_LIFE);
        usage.used(&item("Calendar"), NOW + HALF_LIFE);
        let names = ["Clocks", "Calendar", "Contacts"];
        assert_eq!(
            shown(&usage, &mut typing, &names, "c"),
            ["Clocks", "Calendar", "Contacts"]
        );
        // A search opened anew orders by relevance.
        assert_eq!(
            shown(&usage, &mut Typing::new(), &names, "c"),
            ["Contacts", "Calendar", "Clocks"]
        );
    }

    /// Verifies: R21.8. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_latch_made_for_no_longer_text_than_shown_takes_no_top() {
        // The Calc was shown on top for `c` before the Calendar came, which
        // is latched to `c`. Typed on to `ca` and `cal`, the Calendar's
        // latch is still the one of `c`, a text no longer than the one the
        // Calc was shown for: the Calc stays on top.
        let mut usage = Usage::new();
        let pattern = Pattern::new("c").expect("a term");
        let as_shown = shown_as(&usage, &pattern, &item("Calendar"), "Calendar", NOW);
        usage.chosen(&pattern, &item("Calendar"), &as_shown, NOW);
        let mut typing = Typing::new();
        assert_eq!(shown(&usage, &mut typing, &["Calc"], "c"), ["Calc"]);
        let names = ["Calc", "Calendar"];
        assert_eq!(
            shown(&usage, &mut typing, &names, "c"),
            ["Calc", "Calendar"]
        );
        assert_eq!(
            shown(&usage, &mut typing, &names, "ca"),
            ["Calc", "Calendar"]
        );
        assert_eq!(
            shown(&usage, &mut typing, &names, "cal"),
            ["Calc", "Calendar"]
        );
        // A latch the person makes for `cale` takes it.
        let cale = Pattern::new("cale").expect("a term");
        let as_shown = shown_as(&usage, &cale, &item("Calendar"), "Calendar", NOW + 1);
        usage.chosen(&cale, &item("Calendar"), &as_shown, NOW + 1);
        assert_eq!(shown(&usage, &mut typing, &names, "cale"), ["Calendar"]);
        let mut typing = Typing::new();
        assert_eq!(shown(&Usage::new(), &mut typing, &names, "cal")[0], "Calc");
        assert_eq!(shown(&usage, &mut typing, &names, "cale")[0], "Calendar");
    }

    /// Verifies: R21.8. Technique: state-transition. Oracle: specification.
    #[test]
    fn each_section_keeps_its_top_while_typed_in_whatever_order_the_sections_answer() {
        // The shell's own section -- apps and settings, ranked together in
        // one call -- and a provider's section, each its own typing. For
        // `abc` the second of each scores more, its `C` beginning a word
        // by camel case: ordered afresh, each top would jump.
        let usage = Usage::new();
        let own = ["abc_lo", "abCdefg"];
        let provider = ["abc_lo.txt", "abCdefg.txt"];
        assert_eq!(
            shown(&usage, &mut Typing::new(), &own, "abc"),
            ["abCdefg", "abc_lo"]
        );
        assert_eq!(
            shown(&usage, &mut Typing::new(), &provider, "abc"),
            ["abCdefg.txt", "abc_lo.txt"]
        );
        let (mut own_typing, mut provider_typing) = (Typing::new(), Typing::new());
        // `ab`: the provider answers first, the shell after.
        assert_eq!(
            shown(&usage, &mut provider_typing, &provider, "ab"),
            ["abc_lo.txt", "abCdefg.txt"]
        );
        assert_eq!(
            shown(&usage, &mut own_typing, &own, "ab"),
            ["abc_lo", "abCdefg"]
        );
        // `abc`: the shell answers first, the provider after; each section
        // keeps its top.
        assert_eq!(
            shown(&usage, &mut own_typing, &own, "abc"),
            ["abc_lo", "abCdefg"]
        );
        assert_eq!(
            shown(&usage, &mut provider_typing, &provider, "abc"),
            ["abc_lo.txt", "abCdefg.txt"]
        );
        assert_eq!(own_typing.top(), Some(&item("abc_lo")));
        assert_eq!(provider_typing.top(), Some(&item("abc_lo.txt")));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R21.8. Technique: property. Oracle: invariant.
        #[test]
        fn a_top_that_still_matches_as_closely_stays_on_top_unless_a_longer_latch_takes_it(
            uses in prop::collection::vec((0_usize..6, 0_i64..HALF_LIFE), 0..6),
            choices in prop::collection::vec(("[a-d]{1,4}", 0_usize..6), 0..4),
            keys in prop::collection::vec("[a-d ]{1,2}", 1..6),
        ) {
            let names = ["abcd", "bad cab", "Abc Dab", "cab_ad", "dab bad", "aBcD"];
            let mut usage = Usage::new();
            for (name, at) in uses {
                usage.used(&item(names[name]), NOW + at);
            }
            for (text, name) in choices {
                let Some(pattern) = Pattern::new(&text) else { continue };
                if let Some(found) = pattern.fuzzy(&Candidate::new(names[name])) {
                    let as_shown = usage.ranking(&pattern, NOW).relevance(&item(names[name]), &found);
                    usage.chosen(&pattern, &item(names[name]), &as_shown, NOW);
                }
            }
            let mut typing = Typing::new();
            let mut typed = String::new();
            let mut before: Option<(Pattern, Vec<Item>, MatchKind)> = None;
            for key in keys {
                typed.push_str(&key);
                let Some(pattern) = Pattern::new(&typed) else { continue };
                let ranking = usage.ranking(&pattern, NOW);
                let mut results: Vec<Ranked<()>> = names
                    .iter()
                    .filter_map(|&name| {
                        let found = pattern.fuzzy(&Candidate::new(name))?;
                        Some(Ranked { item: item(name), relevance: ranking.relevance(&item(name), &found), result: () })
                    })
                    .collect();
                typing.order(&pattern, &mut results);
                if let Some((earlier, order, kind)) = &before {
                    assert!(pattern.extends(earlier));
                    let items: Vec<&Item> = results.iter().map(|ranked| &ranked.item).collect();
                    if pattern == *earlier {
                        // The same text: what was shown keeps its order,
                        // first.
                        let kept: Vec<&Item> = order.iter().filter(|item| items.contains(item)).collect();
                        assert_eq!(items[..kept.len()], kept[..]);
                    } else if let Some(kept) = results.iter().find(|ranked| Some(&ranked.item) == order.first() && ranked.relevance.kind() >= *kind) {
                        // Typed on: the top stays, or a longer latch took it.
                        let first = &results[0];
                        assert!(
                            first.item == kept.item
                                || (first.relevance.latch() > earlier.characters()
                                    && first.relevance.latch() > kept.relevance.latch())
                        );
                    }
                }
                // Typed on, each but the first in the order of relevance.
                if before.as_ref().is_some_and(|(earlier, _, _)| *earlier != pattern) {
                    for (one, next) in results.iter().skip(1).zip(results.iter().skip(2)) {
                        assert!(one.relevance >= next.relevance);
                    }
                }
                before = results.first().map(|first| {
                    (pattern.clone(), results.iter().map(|ranked| ranked.item.clone()).collect(), first.relevance.kind())
                });
            }
        }
    }
}
