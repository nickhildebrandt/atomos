// SPDX-License-Identifier: GPL-3.0-or-later

//! The history of a window's calculations: GNOME Calculator 51.1's
//! src/math-history.vala, `insert_entry`, `load_entry` and `clear`, and
//! the port's cap, search and tape. Upstream has no test of them; each
//! test derives its expectation from the upstream lines it cites, or from
//! the module's documentation where the port adds the rule.

use atomos_calculator_model::form::{Form, Shown};
use atomos_calculator_model::history::{Addition, Calculation, History, LIMIT, SCREENFUL};
use atomos_multiprecision::Rational;
use proptest::prelude::*;

/// A calculation of an equation and its answer, shown as a decimal that is
/// its value, its exact value not kept.
fn shown_exactly(equation: impl Into<String>, answer: &str) -> Calculation {
    let shown = Shown {
        text: answer.to_owned(),
        ..Shown::default()
    };
    Calculation::new(equation, shown, None)
}

/// A calculation of the `n`th equation, `n+n`, and its answer.
fn numbered(n: usize) -> Calculation {
    shown_exactly(format!("{n}+{n}"), &(n * 2).to_string())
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
    history.add(shown_exactly("2+2", "4"));
    assert_eq!(history.add(shown_exactly("2+2", "4.0")), Addition::Repeated);
    assert_eq!(history.len(), 1);
    assert_eq!(
        history.get(0).map(|newest| newest.answer.as_str()),
        Some("4")
    );
    history.add(shown_exactly("3+3", "6"));
    assert_eq!(
        history.add(shown_exactly("2+2", "4")),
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
    history.add(shown_exactly("1000+1", "1001"));
    history.add(numbered(1));
    history.set_answer(1, shown_exactly("", "1,001").shown());
    history.set_answer(2, shown_exactly("", "nothing there").shown());
    assert_eq!(history.tape()[0], shown_exactly("1000+1", "1,001"));
    assert_eq!(history.len(), 2);
}

/// Verifies: Q-601 (the history keeps the form that was shown). Technique:
/// state transition (a decimal shown, then its fraction). Oracle: the
/// module's documentation -- the text, the form and the marker change, the
/// equation and the exact value stay.
#[test]
fn an_answer_shown_in_another_form_keeps_its_equation_and_value() {
    let mut history = History::new();
    let third = Rational::fraction(1, 3);
    let decimal = Shown {
        text: "0.333333333".to_owned(),
        form: Form::Decimal,
        approximate: true,
    };
    history.add(Calculation::new("1\u{f7}3", decimal, Some(third.clone())));
    let fraction = Shown {
        text: "1\u{2044}3".to_owned(),
        form: Form::ImproperFraction,
        approximate: false,
    };
    history.set_answer(0, fraction.clone());
    let kept = history.tape()[0].clone();
    assert_eq!(kept.shown(), fraction);
    assert_eq!(kept.equation, "1\u{f7}3");
    assert_eq!(kept.value, Some(third));
}

#[test]
fn a_restored_tape_keeps_repeated_equations_as_written() {
    // math-history.vala:67, `load_entry` appends without comparing.
    let tape = vec![shown_exactly("1+1", "2"), shown_exactly("1+1", "2")];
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
    let calculation = shown_exactly("6\u{d7}7", "42");
    assert_eq!(calculation.to_string(), "6\u{d7}7 = 42");
}

/// Verifies: Q-601 (a value shown rounded is marked). Technique:
/// partition (an answer marked approximate). Oracle: the module's
/// documentation -- Copy Calculation relates the two by "\u{2248}".
#[test]
fn an_approximate_answer_is_related_by_almost_equal() {
    let shown = Shown {
        text: "0.333333333".to_owned(),
        form: Form::Decimal,
        approximate: true,
    };
    let calculation = Calculation::new("1\u{f7}3", shown, Some(Rational::fraction(1, 3)));
    assert_eq!(calculation.to_string(), "1\u{f7}3 \u{2248} 0.333333333");
}

#[test]
fn a_search_finds_either_text_whatever_its_case() {
    let calculation = shown_exactly("sin(30)+Pi", "4.141592654");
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
    let calculation = shown_exactly("\u{3a3}\u{3a3}", "1");
    assert!(calculation.matches("\u{3a3}"));
    assert!(calculation.matches("\u{3c3}\u{3c3}"));
}

#[test]
fn a_search_folds_case_and_accents_as_every_filter_of_the_desktop() {
    let calculation = shown_exactly("Caf\u{e9}", "3");
    assert!(calculation.matches("cafe"));
    assert!(calculation.matches("CAF\u{c9}"));
    assert!(shown_exactly("Cafe", "3").matches("caf\u{e9}"));
    assert!(shown_exactly("2 \u{b5}m", "2e-6").matches("\u{3bc}m"));
    assert!(calculation.matches("\u{301}"), "a mark alone keeps all");
    assert!(!calculation.matches("tea"));
}

/// Verifies: Q-601 (a fraction in the history is found as one types it).
/// Technique: partition -- the solidus, the fraction slash, the space for
/// the thin space. Oracle: Q-601 and decision 0205: a fraction shown with
/// U+2044 is found by the `/` a keyboard has, and the mixed number's thin
/// space folds to the space.
#[test]
fn a_search_finds_a_fraction_by_its_solidus() {
    let fraction = shown_exactly("7\u{f7}4", "1\u{2009}3\u{2044}4");
    for query in ["3/4", "3\u{2044}4", "1 3/4", "1\u{2009}3"] {
        assert!(fraction.matches(query), "{query:?}");
    }
    assert!(!fraction.matches("4/3"));
    assert!(shown_exactly("7/4", "1.75").matches("7\u{2044}4"));
}

/// A calculation of a short equation and answer, of any characters.
fn calculation() -> impl Strategy<Value = Calculation> {
    ("\\PC{0,8}", "\\PC{0,8}").prop_map(|(equation, answer)| shown_exactly(equation, &answer))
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
