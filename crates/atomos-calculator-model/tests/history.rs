// SPDX-License-Identifier: GPL-3.0-or-later

//! The history of a window's calculations: GNOME Calculator 51.1's
//! src/math-history.vala, `insert_entry`, `load_entry` and `clear`, and
//! the port's cap, search and tape. Upstream has no test of them; each
//! test derives its expectation from the upstream lines it cites, or from
//! the module's documentation where the port adds the rule.

use atomos_calculator_model::history::{Addition, Calculation, History, LIMIT, SCREENFUL};
use proptest::prelude::*;

/// A calculation of the `n`th equation, `n+n`, and its answer.
fn numbered(n: usize) -> Calculation {
    Calculation::new(format!("{n}+{n}"), (n * 2).to_string())
}

/// The equations of a history, newest first.
fn equations(history: &History) -> Vec<String> {
    history
        .iter()
        .map(|calculation| calculation.equation.clone())
        .collect()
}

#[test]
fn a_solve_is_added_as_the_newest_calculation() {
    let mut history = History::new();
    assert!(history.is_empty());
    assert_eq!(history.add(numbered(1)), Addition::Added);
    assert_eq!(history.add(numbered(2)), Addition::Added);
    assert_eq!(equations(&history), ["2+2", "1+1"]);
    assert_eq!(history.len(), 2);
    assert_eq!(history.get(0), Some(&numbered(2)));
    assert_eq!(history.get(2), None);
}

#[test]
fn a_repeated_equation_is_not_added_again() {
    // math-history.vala:61, `if (last_equation == equation) return;`: the
    // equation alone is compared, the answer not.
    let mut history = History::new();
    history.add(Calculation::new("2+2", "4"));
    assert_eq!(
        history.add(Calculation::new("2+2", "4.0")),
        Addition::Repeated
    );
    assert_eq!(history.len(), 1);
    assert_eq!(
        history.get(0).map(|newest| newest.answer.as_str()),
        Some("4")
    );
    history.add(Calculation::new("3+3", "6"));
    assert_eq!(
        history.add(Calculation::new("2+2", "4")),
        Addition::Added,
        "only the newest equation is compared"
    );
}

#[test]
fn the_oldest_calculation_goes_past_the_limit() {
    let mut history = History::new();
    for n in 0..LIMIT {
        assert_eq!(history.add(numbered(n)), Addition::Added);
    }
    assert_eq!(history.add(numbered(LIMIT)), Addition::Displaced);
    assert_eq!(history.len(), LIMIT);
    assert_eq!(history.get(0), Some(&numbered(LIMIT)));
    assert_eq!(history.get(LIMIT - 1), Some(&numbered(1)));
}

#[test]
fn clearing_empties_the_history_and_forgets_the_newest_equation() {
    // math-history.vala:74, `last_equation = null` in `clear`.
    let mut history = History::new();
    history.add(numbered(1));
    history.clear();
    assert!(history.is_empty());
    assert_eq!(history.add(numbered(1)), Addition::Added);
}

#[test]
fn an_answer_is_written_anew_in_its_place() {
    let mut history = History::new();
    history.add(Calculation::new("1000+1", "1001"));
    history.add(numbered(1));
    history.set_answer(1, "1,001".to_owned());
    history.set_answer(2, "nothing there".to_owned());
    assert_eq!(history.tape()[0], Calculation::new("1000+1", "1,001"));
    assert_eq!(history.len(), 2);
}

#[test]
fn a_restored_tape_keeps_repeated_equations_as_written() {
    // math-history.vala:67, `load_entry` appends without comparing.
    let tape = vec![Calculation::new("1+1", "2"), Calculation::new("1+1", "2")];
    let history = History::restored(tape.clone());
    assert_eq!(history.len(), 2);
    assert_eq!(history.tape(), tape);
}

#[test]
fn a_tape_longer_than_the_limit_keeps_its_newest_calculations() {
    let tape: Vec<Calculation> = (0..LIMIT + 5).map(numbered).collect();
    let history = History::restored(tape.clone());
    assert_eq!(history.len(), LIMIT);
    assert_eq!(history.get(0), Some(&numbered(LIMIT + 4)));
    assert_eq!(history.tape(), tape[5..]);
}

#[test]
fn a_history_is_searched_beyond_a_screenful() {
    let mut history = History::new();
    for n in 0..SCREENFUL {
        history.add(numbered(n));
    }
    assert!(!history.searchable());
    history.add(numbered(SCREENFUL));
    assert!(history.searchable());
}

#[test]
fn a_calculation_is_one_line_of_equation_and_answer() {
    let calculation = Calculation::new("6\u{d7}7", "42");
    assert_eq!(calculation.to_string(), "6\u{d7}7 = 42");
}

#[test]
fn a_search_finds_either_text_whatever_its_case() {
    let calculation = Calculation::new("sin(30)+Pi", "4.141592654");
    for query in ["", "SIN", "pi", "+p", "4.14", "141592654"] {
        assert!(calculation.matches(query), "{query:?}");
    }
    for query in ["cos", "30)+pi4", "42"] {
        assert!(!calculation.matches(query), "{query:?}");
    }
}

#[test]
fn a_search_folds_each_character_alone() {
    // The text as a whole would fold its last capital sigma to the final
    // sigma, which a query of the same piece does not.
    let calculation = Calculation::new("\u{3a3}\u{3a3}", "1");
    assert!(calculation.matches("\u{3a3}"));
    assert!(calculation.matches("\u{3c3}\u{3c3}"));
}

#[test]
fn a_search_folds_case_and_accents_as_every_filter_of_the_desktop() {
    let calculation = Calculation::new("Caf\u{e9}", "3");
    assert!(calculation.matches("cafe"));
    assert!(calculation.matches("CAF\u{c9}"));
    assert!(Calculation::new("Cafe", "3").matches("caf\u{e9}"));
    assert!(Calculation::new("2 \u{b5}m", "2e-6").matches("\u{3bc}m"));
    assert!(calculation.matches("\u{301}"), "a mark alone keeps all");
    assert!(!calculation.matches("tea"));
}

/// A calculation of a short equation and answer, of any characters.
fn calculation() -> impl Strategy<Value = Calculation> {
    ("\\PC{0,8}", "\\PC{0,8}").prop_map(|(equation, answer)| Calculation::new(equation, answer))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn the_history_never_holds_more_than_the_limit(
        added in proptest::collection::vec(calculation(), 0..(LIMIT * 2)),
    ) {
        let mut history = History::new();
        for calculation in added {
            history.add(calculation);
            prop_assert!(history.len() <= LIMIT);
        }
    }

    #[test]
    fn the_newest_calculation_is_first_and_the_order_is_kept(
        added in proptest::collection::vec(calculation(), 0..(LIMIT * 2)),
    ) {
        let mut history = History::new();
        let mut kept: Vec<Calculation> = Vec::new();
        for calculation in added {
            let repeated = kept.first().is_some_and(|newest| newest.equation == calculation.equation);
            let full = kept.len() == LIMIT;
            let addition = history.add(calculation.clone());
            let expected = match (repeated, full) {
                (true, _) => Addition::Repeated,
                (false, false) => Addition::Added,
                (false, true) => Addition::Displaced,
            };
            prop_assert_eq!(addition, expected);
            if !repeated {
                prop_assert_eq!(history.get(0), Some(&calculation));
                kept.insert(0, calculation);
                kept.truncate(LIMIT);
            }
        }
        prop_assert_eq!(history.iter().cloned().collect::<Vec<_>>(), kept);
    }

    #[test]
    fn a_history_restored_from_its_tape_is_the_same(
        added in proptest::collection::vec(calculation(), 0..(LIMIT * 2)),
    ) {
        let mut history = History::new();
        for calculation in added {
            history.add(calculation);
        }
        let restored = History::restored(history.tape());
        prop_assert_eq!(&restored, &history);
        prop_assert_eq!(restored.tape(), history.tape());
    }

    #[test]
    fn a_tape_of_at_most_the_limit_comes_back_whole(
        tape in proptest::collection::vec(calculation(), 0..=LIMIT),
    ) {
        prop_assert_eq!(History::restored(tape.clone()).tape(), tape);
    }

    #[test]
    fn every_piece_of_either_text_is_found_in_any_ascii_case(
        calculation in calculation(),
        from_equation in any::<bool>(),
        start in any::<prop::sample::Index>(),
        length in any::<prop::sample::Index>(),
        upper in any::<bool>(),
    ) {
        let text = if from_equation { &calculation.equation } else { &calculation.answer };
        let characters: Vec<char> = text.chars().collect();
        let first = start.index(characters.len() + 1);
        let last = first + length.index(characters.len() - first + 1);
        let piece: String = characters[first..last].iter().collect();
        let query = if upper { piece.to_ascii_uppercase() } else { piece.to_ascii_lowercase() };
        prop_assert!(calculation.matches(&piece), "{:?} in {:?}", piece, calculation);
        prop_assert!(calculation.matches(&query), "{:?} in {:?}", query, calculation);
    }
}
